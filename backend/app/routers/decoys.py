import json
import re
from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    DecoyCustomer,
    DecoyEmployee,
    DecoyQueryLog,
    DecoyWebEvent,
    ThreatAnalysis,
)
from app.schemas import DecoyApiProbeIn, DecoyLoginIn, DecoyQueryIn
from app.services.alert_hub import create_and_broadcast_alert
from app.services.ml_engine import ml_engine

router = APIRouter(tags=["Module 05 & 06 - Decoy Database & Decoy Web App"])

SQLI_PATTERN = re.compile(
    r"(\bunion\b|\bor\s+1\s*=\s*1\b|\bdrop\b|\bdelete\b|\balter\b|\btruncate\b|--|/\*|\bxp_cmdshell\b|\binformation_schema\b|\bsleep\s*\()",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Module 05: Decoy Database System
# ---------------------------------------------------------------------------
@router.get("/api/decoy-db")
def get_decoy_db_overview(db: Session = Depends(get_db)):
    customers = db.query(DecoyCustomer).all()
    employees = db.query(DecoyEmployee).all()
    query_logs = db.query(DecoyQueryLog).order_by(DecoyQueryLog.created_at.desc()).limit(40).all()
    return {
        "customers": customers,
        "employees": employees,
        "query_logs": query_logs,
    }


@router.post("/api/decoy-db/query")
def execute_decoy_query(payload: DecoyQueryIn, db: Session = Depends(get_db)):
    q = payload.query_text.strip()
    q_lower = q.lower()
    sqli_matches = SQLI_PATTERN.findall(q)
    is_bulk = "select *" in q_lower or "limit" not in q_lower and "select" in q_lower
    is_drop = any(k in q_lower for k in ("drop ", "truncate ", "delete ", "alter "))
    is_schema = "information_schema" in q_lower or "sqlite_master" in q_lower or "pg_catalog" in q_lower

    if is_drop:
        attack_type = "DROP_ATTEMPT"
    elif sqli_matches:
        attack_type = "SQL_INJECTION"
    elif is_schema:
        attack_type = "SCHEMA_RECON"
    elif is_bulk:
        attack_type = "DATA_EXFILTRATION"
    else:
        attack_type = "NORMAL"

    is_suspicious = attack_type != "NORMAL"

    ml_res = ml_engine.predict(
        {
            "failed_logins": 1,
            "unique_ports_scanned": 1,
            "payload_suspicious_score": 0.94 if is_suspicious else 0.12,
            "honeytoken_triggered": 0,
            "honeyfile_accessed": 0,
            "lateral_hops": 0,
            "requests_per_min": 55.0 if is_suspicious else 6.0,
            "sql_injection_markers": max(len(sqli_matches), 2 if is_drop or is_schema else 0),
        }
    )

    # Return safe synthetic preview rows (never executes destructive raw SQL)
    preview_rows = []
    if "employee" in q_lower:
        preview_rows = [
            {"employee_code": e.employee_code, "full_name": e.full_name, "department": e.department, "salary_band": e.salary_band}
            for e in db.query(DecoyEmployee).limit(4).all()
        ]
    else:
        preview_rows = [
            {"full_name": c.full_name, "email": c.email, "account_number": c.account_number, "balance_usd": c.balance_usd}
            for c in db.query(DecoyCustomer).limit(5).all()
        ]

    log = DecoyQueryLog(
        source_ip=payload.source_ip,
        db_user=payload.db_user,
        query_text=q[:1000],
        is_suspicious=is_suspicious,
        attack_type=attack_type,
        rows_returned=len(preview_rows),
        risk_score=ml_res["risk_score"],
    )
    db.add(log)

    if is_suspicious:
        db.add(ThreatAnalysis(
            source_module="M05 Decoy Database",
            source_ip=payload.source_ip,
            event_summary=f"{attack_type}: {q[:120]}",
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
    db.refresh(log)

    if is_suspicious:
        create_and_broadcast_alert(
            db,
            title=f"Decoy Database {attack_type} Detected",
            description=f"User '{payload.db_user}' from {payload.source_ip} executed suspicious query: {q[:140]}",
            module_code="M05",
            module_name="Decoy Database System",
            source_ip=payload.source_ip,
            severity=ml_res["severity"],
            risk_score=ml_res["risk_score"],
        )

    return {"log": log, "synthetic_rows": preview_rows, "ml_assessment": ml_res}


# ---------------------------------------------------------------------------
# Module 06: Decoy Web Application
# ---------------------------------------------------------------------------
@router.get("/api/decoy-web/events")
def list_decoy_web_events(db: Session = Depends(get_db)):
    events = db.query(DecoyWebEvent).order_by(DecoyWebEvent.created_at.desc()).limit(50).all()
    return {
        "events": events,
        "decoy_portals": [
            {"name": "Simulated Admin Portal", "url": "/decoy-portal/admin"},
            {"name": "Simulated Employee SSO Portal", "url": "/decoy-portal/employee"},
        ],
        "decoy_endpoints": [
            "/api/decoy/v1/internal/users/export",
            "/api/decoy/v1/admin/config",
            "/api/decoy/v1/.env",
        ],
    }


@router.post("/api/decoy-web/login")
def decoy_portal_login(payload: DecoyLoginIn, request: Request, db: Session = Depends(get_db)):
    src_ip = payload.source_ip or (request.client.host if request.client else "127.0.0.1")
    ua = request.headers.get("user-agent", "Browser")
    attack_type = "SQLi Login Bypass" if SQLI_PATTERN.search(payload.username + payload.password) else "Portal Credential Probe"

    ev = DecoyWebEvent(
        portal_type=payload.portal_type,
        endpoint=f"/decoy-portal/{payload.portal_type}",
        method="POST",
        source_ip=src_ip,
        username_attempted=payload.username,
        headers_summary=f"User-Agent: {ua}",
        payload=json.dumps({"username": payload.username, "password_len": len(payload.password)}),
        is_suspicious=True,
        attack_type=attack_type,
        status_code=401,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)

    create_and_broadcast_alert(
        db,
        title=f"Decoy Web Portal Login Attempt ({payload.portal_type})",
        description=f"Unauthorized login attempt with username '{payload.username}' from {src_ip} ({attack_type}).",
        module_code="M06",
        module_name="Decoy Web Application",
        source_ip=src_ip,
        severity="High" if "SQLi" not in attack_type else "Critical",
        risk_score=88.0 if "SQLi" in attack_type else 72.0,
    )
    return {"authenticated": False, "message": "Invalid credentials. Security event recorded.", "event": ev}


@router.post("/api/decoy-web/probe")
def decoy_api_probe(payload: DecoyApiProbeIn, request: Request, db: Session = Depends(get_db)):
    src_ip = payload.source_ip or (request.client.host if request.client else "127.0.0.1")
    ev = DecoyWebEvent(
        portal_type="decoy_api",
        endpoint=payload.endpoint,
        method=payload.method.upper(),
        source_ip=src_ip,
        username_attempted="api_probe",
        headers_summary=f"User-Agent: {request.headers.get('user-agent', 'API-Client')}",
        payload=payload.payload[:800],
        is_suspicious=True,
        attack_type="Decoy API Enumeration",
        status_code=403,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)

    create_and_broadcast_alert(
        db,
        title=f"Decoy API Endpoint Probed: {payload.endpoint}",
        description=f"{payload.method.upper()} request to decoy endpoint {payload.endpoint} from {src_ip}.",
        module_code="M06",
        module_name="Decoy Web Application",
        source_ip=src_ip,
        severity="High",
        risk_score=78.5,
    )
    return JSONResponse(
        status_code=403,
        content={"error": "Forbidden", "decoy_trap": True, "event_id": ev.id},
    )


@router.get("/api/decoy/v1/{trap_path:path}")
def catch_decoy_api_get(trap_path: str, request: Request, db: Session = Depends(get_db)):
    src_ip = request.client.host if request.client else "127.0.0.1"
    endpoint = f"/api/decoy/v1/{trap_path}"
    ev = DecoyWebEvent(
        portal_type="decoy_api",
        endpoint=endpoint,
        method="GET",
        source_ip=src_ip,
        username_attempted="unauthenticated",
        headers_summary=f"User-Agent: {request.headers.get('user-agent', 'Unknown')}",
        payload="",
        is_suspicious=True,
        attack_type="Unauthorized Decoy API Access",
        status_code=403,
    )
    db.add(ev)
    db.commit()
    create_and_broadcast_alert(
        db,
        title=f"Direct Decoy API Access: {endpoint}",
        description=f"External client {src_ip} requested fake internal endpoint {endpoint}.",
        module_code="M06",
        module_name="Decoy Web Application",
        source_ip=src_ip,
        severity="High",
        risk_score=80.0,
    )
    return JSONResponse(status_code=403, content={"detail": "Access denied", "trace_id": ev.id})


@router.get("/decoy-portal/{portal_name}", response_class=HTMLResponse)
def render_decoy_portal(portal_name: str):
    title = "Enterprise Root Admin Console" if portal_name == "admin" else "Corporate Employee SSO Portal"
    return f"""<!doctype html>
<html>
<head><title>{title}</title>
<style>
  body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; display:flex; justify-content:center; align-items:center; height:100vh; margin:0; }}
  .card {{ background: #1e293b; padding: 32px; border-radius: 12px; border: 1px solid #334155; width: 340px; }}
  input {{ width:100%; padding:10px; margin:8px 0 14px; border-radius:6px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box; }}
  button {{ width:100%; padding:10px; border-radius:6px; border:none; background:#0d9488; color:#fff; font-weight:600; cursor:pointer; }}
  #msg {{ margin-top:12px; font-size:13px; color:#f87171; }}
</style></head>
<body>
  <div class="card">
    <h2 style="margin-top:0">{title}</h2>
    <form id="f">
      <label>Username</label><input id="u" placeholder="admin@corp.internal" required />
      <label>Password</label><input id="p" type="password" placeholder="••••••••" required />
      <button type="submit">Sign In</button>
    </form>
    <div id="msg"></div>
  </div>
  <script>
    document.getElementById('f').addEventListener('submit', async (e) => {{
      e.preventDefault();
      const res = await fetch('/api/decoy-web/login', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ portal_type: '{portal_name}_portal', username: u.value, password: p.value }})
      }});
      const data = await res.json();
      document.getElementById('msg').innerText = data.message || 'Authentication failed';
    }});
  </script>
</body></html>"""
