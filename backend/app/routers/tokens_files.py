import secrets
from datetime import datetime, timezone
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Honeyfile, HoneyfileAccessLog, Honeytoken, HoneytokenTrigger
from app.schemas import (
    HoneyfileCreate,
    HoneyfileSimulateAccess,
    HoneytokenCreate,
    HoneytokenTriggerIn,
)
from app.services.alert_hub import create_and_broadcast_alert
from app.services.honeyfile_watcher import honeyfile_watcher

router = APIRouter(tags=["Module 03 & 04 - Honeytokens & Honeyfiles"])


def _generate_token_value(token_type: str) -> str:
    rand = secrets.token_hex(10)
    if token_type == "AWS_ACCESS_KEY":
        return f"AKIA{secrets.token_hex(8).upper()}"
    if token_type == "API_KEY":
        return f"dtk_live_{rand}"
    if token_type == "JWT":
        return f"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{rand}.decoy_sig"
    if token_type == "DB_CREDENTIAL":
        return f"pg_decoy_{rand}"
    return f"canary_{rand}"


# ---------------------------------------------------------------------------
# Module 03: Honeytoken Management
# ---------------------------------------------------------------------------
@router.get("/api/honeytokens")
def list_honeytokens(db: Session = Depends(get_db)):
    tokens = db.query(Honeytoken).order_by(Honeytoken.id.desc()).all()
    triggers = db.query(HoneytokenTrigger).order_by(HoneytokenTrigger.triggered_at.desc()).limit(40).all()
    return {"tokens": tokens, "triggers": triggers}


@router.post("/api/honeytokens")
def create_honeytoken(payload: HoneytokenCreate, db: Session = Depends(get_db)):
    token_val = _generate_token_value(payload.token_type)
    ht = Honeytoken(
        name=payload.name,
        token_type=payload.token_type,
        token_value=token_val,
        decoy_username=payload.decoy_username,
        placed_location=payload.placed_location,
        status="armed",
    )
    db.add(ht)
    db.commit()
    db.refresh(ht)
    return ht


@router.post("/api/honeytokens/trigger")
def trigger_honeytoken(payload: HoneytokenTriggerIn, db: Session = Depends(get_db)):
    ht = db.query(Honeytoken).filter(Honeytoken.token_value == payload.token_value).first()
    if not ht:
        raise HTTPException(status_code=404, detail="Honeytoken value not found")

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    ht.status = "triggered"
    ht.trigger_count = (ht.trigger_count or 0) + 1
    ht.last_triggered_ip = payload.source_ip
    ht.last_triggered_at = now

    trig = HoneytokenTrigger(
        honeytoken_id=ht.id,
        source_ip=payload.source_ip,
        user_agent=payload.user_agent,
        context=payload.context,
        triggered_at=now,
    )
    db.add(trig)
    db.commit()
    db.refresh(trig)

    create_and_broadcast_alert(
        db,
        title=f"Honeytoken Compromised: {ht.name}",
        description=f"Decoy {ht.token_type} ({ht.token_value[:12]}...) placed at '{ht.placed_location}' was used by {payload.source_ip}. Context: {payload.context}",
        module_code="M03",
        module_name="Honeytoken Management",
        source_ip=payload.source_ip,
        severity="Critical",
        risk_score=97.0,
    )
    return {"status": "triggered", "honeytoken": ht, "trigger": trig}


@router.get("/api/canary/{token_value}")
def canary_url_trap(token_value: str, request: Request, db: Session = Depends(get_db)):
    ht = db.query(Honeytoken).filter(Honeytoken.token_value == token_value).first()
    src_ip = request.client.host if request.client else "127.0.0.1"
    ua = request.headers.get("user-agent", "Unknown")
    if ht:
        ht.status = "triggered"
        ht.trigger_count = (ht.trigger_count or 0) + 1
        ht.last_triggered_ip = src_ip
        ht.last_triggered_at = datetime.now(timezone.utc).replace(tzinfo=None)
        db.add(HoneytokenTrigger(
            honeytoken_id=ht.id,
            source_ip=src_ip,
            user_agent=ua,
            context="Canary URL / API endpoint probed",
        ))
        db.commit()
        create_and_broadcast_alert(
            db,
            title=f"Canary Token Probed: {ht.name}",
            description=f"HTTP probe hit canary endpoint for token {ht.name} from {src_ip}.",
            module_code="M03",
            module_name="Honeytoken Management",
            source_ip=src_ip,
            severity="Critical",
            risk_score=95.0,
        )
    return {"status": "error", "code": 403, "message": "Access denied: audit logged"}


# ---------------------------------------------------------------------------
# Module 04: Honeyfile Monitoring
# ---------------------------------------------------------------------------
@router.get("/api/honeyfiles")
def list_honeyfiles(db: Session = Depends(get_db)):
    files = db.query(Honeyfile).order_by(Honeyfile.id.asc()).all()
    logs = db.query(HoneyfileAccessLog).order_by(HoneyfileAccessLog.created_at.desc()).limit(40).all()
    return {"honeyfiles": files, "access_logs": logs, "vault_dir": str(honeyfile_watcher.vault_dir)}


@router.post("/api/honeyfiles")
def create_honeyfile(payload: HoneyfileCreate, db: Session = Depends(get_db)):
    safe_name = Path(payload.filename).name
    if db.query(Honeyfile).filter(Honeyfile.filename == safe_name).first():
        raise HTTPException(status_code=400, detail="Honeyfile with that name already exists")
    fpath, sha, sz = honeyfile_watcher.ensure_file_on_disk(
        safe_name, payload.classification, payload.decoy_category, payload.custom_content
    )
    hf = Honeyfile(
        filename=safe_name,
        file_path=str(fpath),
        classification=payload.classification,
        decoy_category=payload.decoy_category,
        sha256_hash=sha,
        size_bytes=sz,
        integrity_status="intact",
    )
    db.add(hf)
    db.commit()
    db.refresh(hf)
    return hf


@router.get("/api/honeyfiles/{honeyfile_id}/download")
def download_honeyfile_trap(honeyfile_id: int, request: Request, db: Session = Depends(get_db)):
    hf = db.query(Honeyfile).filter(Honeyfile.id == honeyfile_id).first()
    if not hf:
        raise HTTPException(status_code=404, detail="Honeyfile not found")

    src_ip = request.client.host if request.client else "127.0.0.1"
    fpath, _, _ = honeyfile_watcher.ensure_file_on_disk(hf.filename, hf.classification, hf.decoy_category)

    hf.access_count = (hf.access_count or 0) + 1
    hf.integrity_status = "accessed"
    hf.last_accessed_by = src_ip
    hf.last_accessed_at = datetime.now(timezone.utc).replace(tzinfo=None)
    db.add(HoneyfileAccessLog(
        honeyfile_id=hf.id,
        event_type="DOWNLOAD",
        source_ip=src_ip,
        actor=request.headers.get("user-agent", "browser"),
        details=f"Decoy file {hf.filename} downloaded via HTTP trap",
    ))
    db.commit()

    create_and_broadcast_alert(
        db,
        title=f"Honeyfile Downloaded: {hf.filename}",
        description=f"Decoy confidential document '{hf.filename}' was downloaded from {src_ip}.",
        module_code="M04",
        module_name="Honeyfile Monitoring",
        source_ip=src_ip,
        severity="Critical",
        risk_score=92.0,
    )
    return FileResponse(path=str(fpath), filename=hf.filename, media_type="application/octet-stream")


@router.post("/api/honeyfiles/{honeyfile_id}/simulate-access")
def simulate_honeyfile_access(
    honeyfile_id: int,
    payload: HoneyfileSimulateAccess,
    db: Session = Depends(get_db),
):
    hf = db.query(Honeyfile).filter(Honeyfile.id == honeyfile_id).first()
    if not hf:
        raise HTTPException(status_code=404, detail="Honeyfile not found")

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    hf.access_count = (hf.access_count or 0) + 1
    hf.integrity_status = "modified" if payload.event_type == "MODIFY" else "accessed"
    hf.last_accessed_by = payload.source_ip
    hf.last_accessed_at = now

    log = HoneyfileAccessLog(
        honeyfile_id=hf.id,
        event_type=payload.event_type,
        source_ip=payload.source_ip,
        actor=payload.actor,
        details=payload.details,
        created_at=now,
    )
    db.add(log)
    db.commit()
    db.refresh(log)

    create_and_broadcast_alert(
        db,
        title=f"Unauthorized Honeyfile {payload.event_type}: {hf.filename}",
        description=f"Actor '{payload.actor}' from {payload.source_ip} performed {payload.event_type} on {hf.filename}.",
        module_code="M04",
        module_name="Honeyfile Monitoring",
        source_ip=payload.source_ip,
        severity="Critical",
        risk_score=93.5,
    )
    return log
