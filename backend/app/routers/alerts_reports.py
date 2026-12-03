import json
from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import SecurityAlert, SecurityReport
from app.schemas import AlertStatusUpdate, ReportGenerateRequest
from app.services.alert_hub import ws_manager
from app.services.report_generator import (
    aggregate_period_metrics,
    generate_and_save_report,
    render_report_csv,
    render_report_pdf,
)

router = APIRouter(tags=["Module 10 & 12 - Real-Time Alerts & Security Reports"])


# ---------------------------------------------------------------------------
# Module 10: Real-Time Alert Management & WebSocket Stream
# ---------------------------------------------------------------------------
@router.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep connection alive and handle client pings
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)


@router.get("/api/alerts")
def list_alerts(
    severity: str | None = None,
    status: str | None = None,
    db: Session = Depends(get_db),
):
    q = db.query(SecurityAlert)
    if severity and severity != "All":
        q = q.filter(SecurityAlert.severity == severity)
    if status and status != "All":
        q = q.filter(SecurityAlert.status == status)
    alerts = q.order_by(SecurityAlert.created_at.desc()).limit(100).all()
    return {"alerts": alerts}


@router.patch("/api/alerts/{alert_id}")
def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    db: Session = Depends(get_db),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    alert.status = payload.status
    if payload.assigned_to is not None:
        alert.assigned_to = payload.assigned_to
    if payload.analyst_notes is not None:
        alert.analyst_notes = payload.analyst_notes

    db.commit()
    db.refresh(alert)

    ws_manager.broadcast_threadsafe(
        {"type": "ALERT_UPDATED", "alert": {"id": alert.id, "status": alert.status}}
    )
    return alert


# ---------------------------------------------------------------------------
# Module 12: Security Reports & Analytics
# ---------------------------------------------------------------------------
@router.get("/api/reports")
def list_reports(period: str = "daily", db: Session = Depends(get_db)):
    reports = db.query(SecurityReport).order_by(SecurityReport.created_at.desc()).limit(30).all()
    live_analytics = aggregate_period_metrics(db, period=period)
    return {"reports": reports, "live_analytics": live_analytics}


@router.post("/api/reports/generate")
def create_report(payload: ReportGenerateRequest, db: Session = Depends(get_db)):
    rep = generate_and_save_report(db, period=payload.period, title=payload.title)
    return rep


@router.get("/api/reports/{report_id}/export/csv")
def export_report_csv(report_id: int, db: Session = Depends(get_db)):
    rep = db.query(SecurityReport).filter(SecurityReport.id == report_id).first()
    if not rep:
        raise HTTPException(status_code=404, detail="Report not found")
    summary = json.loads(rep.summary_json or "{}")
    csv_data = render_report_csv(summary)
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="deception_report_{rep.id}_{rep.period}.csv"'},
    )


@router.get("/api/reports/{report_id}/export/pdf")
def export_report_pdf(report_id: int, db: Session = Depends(get_db)):
    rep = db.query(SecurityReport).filter(SecurityReport.id == report_id).first()
    if not rep:
        raise HTTPException(status_code=404, detail="Report not found")
    summary = json.loads(rep.summary_json or "{}")
    pdf_bytes = render_report_pdf(rep.title, summary)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="deception_report_{rep.id}_{rep.period}.pdf"'},
    )
