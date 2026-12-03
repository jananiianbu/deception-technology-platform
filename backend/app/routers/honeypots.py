import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import HoneynetEdge, HoneynetNode, Honeypot, HoneypotEvent, LateralMovementLog
from app.schemas import (
    HoneynetNodeCreate,
    HoneypotCreate,
    HoneypotSimulateAttack,
    LateralMovementSimulate,
)
from app.services.alert_hub import create_and_broadcast_alert
from app.services.honeypot_runtime import (
    live_honeypot_manager,
    parse_cowrie_logs,
    parse_heralding_logs,
    record_honeypot_event,
)
from pydantic import BaseModel

router = APIRouter(tags=["Module 01 & 02 - Honeypots & Honeynet"])


class HoneypotLogIngestIn(BaseModel):
    tool: str  # cowrie or heralding
    raw_log: str
    honeypot_id: int | None = None


# ---------------------------------------------------------------------------
# Module 01: Cloud Honeypot Management
# ---------------------------------------------------------------------------
@router.get("/api/honeypots")
def list_honeypots(db: Session = Depends(get_db)):
    pots = db.query(Honeypot).order_by(Honeypot.id.asc()).all()
    events = db.query(HoneypotEvent).order_by(HoneypotEvent.created_at.desc()).limit(50).all()
    return {
        "honeypots": pots,
        "events": events,
        "live_listeners": live_honeypot_manager.status(),
    }


@router.post("/api/honeypots")
def create_honeypot(payload: HoneypotCreate, db: Session = Depends(get_db)):
    if db.query(Honeypot).filter(Honeypot.name == payload.name).first():
        raise HTTPException(status_code=400, detail="Honeypot with this name already exists")
    hp = Honeypot(
        name=payload.name,
        service_type=payload.service_type,
        host=payload.host,
        port=payload.port,
        tool=payload.tool,
        cloud_region=payload.cloud_region,
        aws_instance_id=f"i-{uuid.uuid4().hex[:14]}",
        status="active",
    )
    db.add(hp)
    db.commit()
    db.refresh(hp)
    return hp


@router.patch("/api/honeypots/{honeypot_id}/toggle")
def toggle_honeypot(honeypot_id: int, db: Session = Depends(get_db)):
    hp = db.query(Honeypot).filter(Honeypot.id == honeypot_id).first()
    if not hp:
        raise HTTPException(status_code=404, detail="Honeypot not found")
    hp.status = "paused" if hp.status == "active" else "active"
    db.commit()
    db.refresh(hp)
    return hp


@router.post("/api/honeypots/{honeypot_id}/simulate-attack")
def simulate_honeypot_attack(
    honeypot_id: int,
    payload: HoneypotSimulateAttack,
    db: Session = Depends(get_db),
):
    hp = db.query(Honeypot).filter(Honeypot.id == honeypot_id).first()
    if not hp:
        raise HTTPException(status_code=404, detail="Honeypot not found")
    ev = record_honeypot_event(
        db,
        honeypot=hp,
        source_ip=payload.source_ip,
        source_port=55102,
        username=payload.username,
        password_attempted=payload.password_attempted,
        command_or_path=payload.command_or_path,
        user_agent=payload.user_agent,
        payload=payload.payload or payload.command_or_path,
        tool_source="simulator",
    )
    return ev


@router.post("/api/honeypots/ingest-logs")
def ingest_honeypot_logs(payload: HoneypotLogIngestIn, db: Session = Depends(get_db)):
    tool = payload.tool.lower()
    if tool == "cowrie":
        parsed = parse_cowrie_logs(payload.raw_log)
    elif tool == "heralding":
        parsed = parse_heralding_logs(payload.raw_log)
    else:
        raise HTTPException(status_code=400, detail="Unsupported tool; use cowrie or heralding")

    hp = None
    if payload.honeypot_id:
        hp = db.query(Honeypot).filter(Honeypot.id == payload.honeypot_id).first()
    if not hp:
        hp = db.query(Honeypot).first()

    created = []
    for item in parsed[:25]:
        ev = record_honeypot_event(db, honeypot=hp, **item)
        created.append(ev.id)
    return {"ingested_count": len(created), "event_ids": created}


# ---------------------------------------------------------------------------
# Module 02: Honeynet Management
# ---------------------------------------------------------------------------
@router.get("/api/honeynet")
def get_honeynet(db: Session = Depends(get_db)):
    nodes = db.query(HoneynetNode).order_by(HoneynetNode.id.asc()).all()
    edges = db.query(HoneynetEdge).all()
    movements = (
        db.query(LateralMovementLog)
        .order_by(LateralMovementLog.detected_at.desc())
        .limit(40)
        .all()
    )
    return {"nodes": nodes, "edges": edges, "lateral_movements": movements}


@router.post("/api/honeynet/nodes")
def add_honeynet_node(payload: HoneynetNodeCreate, db: Session = Depends(get_db)):
    if db.query(HoneynetNode).filter(HoneynetNode.node_name == payload.node_name).first():
        raise HTTPException(status_code=400, detail="Node name already exists")
    node = HoneynetNode(**payload.model_dump(), status="online")
    db.add(node)
    db.flush()

    # Connect to first node automatically so it joins the simulated organizational network
    anchor = db.query(HoneynetNode).filter(HoneynetNode.id != node.id).first()
    if anchor:
        db.add(HoneynetEdge(source_node_id=anchor.id, target_node_id=node.id, protocol="TCP", port=22))
    db.commit()
    db.refresh(node)
    return node


@router.post("/api/honeynet/simulate-lateral")
def simulate_lateral_movement(payload: LateralMovementSimulate, db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    log = LateralMovementLog(
        attacker_ip=payload.attacker_ip,
        from_node=payload.from_node,
        to_node=payload.to_node,
        protocol=payload.protocol,
        technique=payload.technique,
        severity="Critical",
        detected_at=now,
    )
    db.add(log)

    src = db.query(HoneynetNode).filter(HoneynetNode.node_name == payload.from_node).first()
    dst = db.query(HoneynetNode).filter(HoneynetNode.node_name == payload.to_node).first()
    if src and dst:
        edge = (
            db.query(HoneynetEdge)
            .filter(
                ((HoneynetEdge.source_node_id == src.id) & (HoneynetEdge.target_node_id == dst.id))
                | ((HoneynetEdge.source_node_id == dst.id) & (HoneynetEdge.target_node_id == src.id))
            )
            .first()
        )
        if edge:
            edge.suspicious_hops = (edge.suspicious_hops or 0) + 1
            edge.last_traversal_at = now
    db.commit()
    db.refresh(log)

    create_and_broadcast_alert(
        db,
        title=f"Lateral Movement: {payload.from_node} -> {payload.to_node}",
        description=f"Attacker {payload.attacker_ip} traversed internal honeynet segment via {payload.protocol} ({payload.technique}).",
        module_code="M02",
        module_name="Honeynet Management",
        source_ip=payload.attacker_ip,
        severity="Critical",
        risk_score=91.5,
    )
    return log
