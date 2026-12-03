import json
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import CloudAccessEvent, CloudDecoyResource, NetworkEvent, ThreatAnalysis
from app.schemas import (
    CloudEventSimulate,
    CloudResourceCreate,
    NetworkLogIngest,
    PortScanSimulate,
)
from app.services.alert_hub import create_and_broadcast_alert
from app.services.cloud_aws import aws_bridge
from app.services.ids_parser import parse_suricata_eve, parse_zeek_log
from app.services.ml_engine import ml_engine

router = APIRouter(tags=["Module 07 & 08 - Cloud Decoy Infra & Network IDS"])


# ---------------------------------------------------------------------------
# Module 07: Cloud Decoy Infrastructure
# ---------------------------------------------------------------------------
@router.get("/api/cloud-infra")
def get_cloud_infra(db: Session = Depends(get_db)):
    resources = db.query(CloudDecoyResource).order_by(CloudDecoyResource.id.asc()).all()
    events = db.query(CloudAccessEvent).order_by(CloudAccessEvent.created_at.desc()).limit(40).all()
    return {
        "resources": resources,
        "events": events,
        "aws_status": aws_bridge.get_integration_status(),
    }


@router.post("/api/cloud-infra/resources")
def create_cloud_decoy(payload: CloudResourceCreate, db: Session = Depends(get_db)):
    if db.query(CloudDecoyResource).filter(CloudDecoyResource.resource_name == payload.resource_name).first():
        raise HTTPException(status_code=400, detail="Cloud decoy resource name already exists")

    id_prefix = {"EC2": "i-", "S3": "arn:aws:s3:::", "Lambda": "arn:aws:lambda:", "SQS": "https://sqs.", "CloudWatch": "/deception/"}
    aws_id = f"{id_prefix.get(payload.resource_type, 'res-')}{payload.resource_name}-{uuid.uuid4().hex[:8]}"

    if payload.resource_type == "S3":
        aws_bridge.upload_decoy_s3_object(f"{payload.resource_name}/decoy_readme.txt", "Synthetic AWS S3 Decoy Trap")

    res = CloudDecoyResource(
        resource_name=payload.resource_name,
        resource_type=payload.resource_type,
        aws_resource_id=aws_id,
        region=payload.region,
        status="active",
        is_live_aws=aws_bridge.has_credentials,
        last_event="Provisioned decoy resource",
    )
    db.add(res)
    db.commit()
    db.refresh(res)
    return res


@router.post("/api/cloud-infra/simulate-access")
def simulate_cloud_access(payload: CloudEventSimulate, db: Session = Depends(get_db)):
    res = db.query(CloudDecoyResource).filter(CloudDecoyResource.id == payload.resource_id).first()
    if not res:
        raise HTTPException(status_code=404, detail="Cloud resource not found")

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    res.access_count = (res.access_count or 0) + 1
    res.last_event = payload.action[:200]
    res.updated_at = now

    ev = CloudAccessEvent(
        resource_id=res.id,
        principal=payload.principal,
        source_ip=payload.source_ip,
        action=payload.action,
        status="Intercepted & Denied",
        is_suspicious=True,
        created_at=now,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)

    create_and_broadcast_alert(
        db,
        title=f"AWS {res.resource_type} Decoy Accessed: {res.resource_name}",
        description=f"Principal {payload.principal} from {payload.source_ip} attempted '{payload.action}'.",
        module_code="M07",
        module_name="Cloud Decoy Infrastructure",
        source_ip=payload.source_ip,
        severity="Critical",
        risk_score=90.5,
    )
    return ev


# ---------------------------------------------------------------------------
# Module 08: Network Monitoring & Threat Detection (Zeek / Suricata / Port Scan)
# ---------------------------------------------------------------------------
@router.get("/api/network-ids")
def get_network_events(db: Session = Depends(get_db)):
    events = db.query(NetworkEvent).order_by(NetworkEvent.created_at.desc()).limit(60).all()
    port_scans = sum(1 for e in events if e.is_port_scan)
    return {
        "events": events,
        "stats": {
            "total_events": len(events),
            "port_scans_detected": port_scans,
            "suricata_events": sum(1 for e in events if e.source_tool == "Suricata"),
            "zeek_events": sum(1 for e in events if e.source_tool == "Zeek"),
        },
    }


@router.post("/api/network-ids/ingest")
def ingest_ids_logs(payload: NetworkLogIngest, db: Session = Depends(get_db)):
    if payload.tool == "Suricata":
        parsed = parse_suricata_eve(payload.raw_log)
    else:
        parsed = parse_zeek_log(payload.raw_log)

    created = []
    for item in parsed[:30]:
        ev = NetworkEvent(**item)
        db.add(ev)
        db.flush()
        created.append(ev)

        if item["is_port_scan"] or item["severity"] in ("High", "Critical"):
            create_and_broadcast_alert(
                db,
                title=f"{item['source_tool']} IDS Alert: {item['signature'][:80]}",
                description=f"{item['src_ip']}:{item['src_port']} -> {item['dest_ip']}:{item['dest_port']} ({item['protocol']})",
                module_code="M08",
                module_name="Network Monitoring & IDS",
                source_ip=item["src_ip"],
                severity=item["severity"],
                risk_score=84.0 if item["is_port_scan"] else 75.0,
            )

    db.commit()
    return {"ingested_count": len(created), "events": created}


@router.post("/api/network-ids/simulate-portscan")
def simulate_port_scan(payload: PortScanSimulate, db: Session = Depends(get_db)):
    ml_res = ml_engine.predict(
        {
            "failed_logins": 1,
            "unique_ports_scanned": len(payload.ports),
            "payload_suspicious_score": 0.62,
            "honeytoken_triggered": 0,
            "honeyfile_accessed": 0,
            "lateral_hops": 0,
            "requests_per_min": len(payload.ports) * 12.0,
            "sql_injection_markers": 0,
        }
    )

    ev = NetworkEvent(
        source_tool="PortScanner",
        src_ip=payload.src_ip,
        src_port=49152,
        dest_ip=payload.dest_ip,
        dest_port=payload.ports[0] if payload.ports else 22,
        protocol="TCP",
        signature=f"TCP SYN Port Scan across {len(payload.ports)} ports ({','.join(map(str, payload.ports[:8]))}...)",
        bytes_transferred=len(payload.ports) * 64,
        is_port_scan=True,
        severity=ml_res["severity"],
        raw_summary=json.dumps(payload.model_dump()),
    )
    db.add(ev)
    db.add(ThreatAnalysis(
        source_module="M08 Network IDS",
        source_ip=payload.src_ip,
        event_summary=f"Port scan ({len(payload.ports)} ports) against {payload.dest_ip}",
        predicted_category=ml_res["predicted_category"],
        confidence=ml_res["confidence"],
        anomaly_score=ml_res["anomaly_score"],
        risk_score=ml_res["risk_score"],
        severity=ml_res["severity"],
        mitre_tactic=ml_res["mitre_tactic"],
        mitre_technique=ml_res["mitre_technique"],
        kill_chain_stage=ml_res["kill_chain_stage"],
        features_json=json.dumps(ml_res["features"]),
    ))
    db.commit()
    db.refresh(ev)

    create_and_broadcast_alert(
        db,
        title=f"Port Scan Detected from {payload.src_ip}",
        description=f"Scanned {len(payload.ports)} ports on {payload.dest_ip}. ML classified as {ml_res['predicted_category']}.",
        module_code="M08",
        module_name="Network Monitoring & IDS",
        source_ip=payload.src_ip,
        severity=ml_res["severity"],
        risk_score=ml_res["risk_score"],
    )
    return {"event": ev, "ml_assessment": ml_res}
