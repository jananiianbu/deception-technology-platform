import csv
import io
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.models import (
    HoneypotEvent,
    NetworkEvent,
    SecurityAlert,
    SecurityReport,
    ThreatAnalysis,
)


def aggregate_period_metrics(db: Session, period: str = "daily") -> Dict[str, Any]:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    days = {"daily": 1, "weekly": 7, "monthly": 30}.get(period, 1)
    cutoff = now - timedelta(days=days)

    alerts = db.query(SecurityAlert).filter(SecurityAlert.created_at >= cutoff).all()
    if not alerts:
        # Include all available alerts if newly seeded
        alerts = db.query(SecurityAlert).all()

    hp_events = db.query(HoneypotEvent).all()
    net_events = db.query(NetworkEvent).all()
    analyses = db.query(ThreatAnalysis).all()

    sev_counts = Counter(a.severity for a in alerts)
    module_counts = Counter(a.module_name for a in alerts)
    ip_counts = Counter(a.source_ip for a in alerts if a.source_ip)
    vector_counts = Counter(t.predicted_category for t in analyses)

    avg_risk = (
        round(sum(a.risk_score for a in alerts) / len(alerts), 2) if alerts else 0.0
    )
    top_vector = vector_counts.most_common(1)[0][0] if vector_counts else "SSH Brute Force"

    return {
        "period": period,
        "generated_at": now.isoformat(),
        "total_alerts": len(alerts),
        "total_honeypot_events": len(hp_events),
        "total_network_events": len(net_events),
        "critical_alerts": sev_counts.get("Critical", 0),
        "high_alerts": sev_counts.get("High", 0),
        "medium_alerts": sev_counts.get("Medium", 0),
        "low_alerts": sev_counts.get("Low", 0),
        "avg_risk_score": avg_risk,
        "top_vector": top_vector,
        "by_module": dict(module_counts.most_common(12)),
        "by_vector": dict(vector_counts.most_common(10)),
        "top_attacker_ips": [{"ip": ip, "hits": cnt} for ip, cnt in ip_counts.most_common(8)],
        "recent_alerts": [
            {
                "id": a.id,
                "title": a.title,
                "module": a.module_name,
                "source_ip": a.source_ip,
                "severity": a.severity,
                "risk_score": a.risk_score,
                "status": a.status,
                "created_at": a.created_at.isoformat(),
            }
            for a in sorted(alerts, key=lambda x: x.created_at, reverse=True)[:20]
        ],
    }


def generate_and_save_report(db: Session, period: str = "daily", title: str = None) -> SecurityReport:
    summary = aggregate_period_metrics(db, period)
    report_title = title or f"{period.capitalize()} Cyber Deception Security Report ({datetime.now(timezone.utc).strftime('%Y-%m-%d')})"
    total_events = (
        summary["total_alerts"]
        + summary["total_honeypot_events"]
        + summary["total_network_events"]
    )
    rep = SecurityReport(
        title=report_title,
        period=period,
        total_events=total_events,
        critical_alerts=summary["critical_alerts"],
        high_alerts=summary["high_alerts"],
        top_vector=summary["top_vector"],
        avg_risk_score=summary["avg_risk_score"],
        summary_json=json.dumps(summary),
    )
    db.add(rep)
    db.commit()
    db.refresh(rep)
    return rep


def render_report_csv(summary: Dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Alert ID", "Title", "Module", "Source IP", "Severity", "Risk Score", "Status", "Timestamp"])
    for item in summary.get("recent_alerts", []):
        writer.writerow([
            item["id"],
            item["title"],
            item["module"],
            item["source_ip"],
            item["severity"],
            item["risk_score"],
            item["status"],
            item["created_at"],
        ])
    return buf.getvalue()


def render_report_pdf(report_title: str, summary: Dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, title=report_title)
    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph("DECEPTION TECHNOLOGY PLATFORM", styles["Title"]))
    elements.append(Paragraph(report_title, styles["Heading2"]))
    elements.append(Paragraph(f"Generated (UTC): {summary.get('generated_at', '')}", styles["Normal"]))
    elements.append(Spacer(1, 14))

    kpi_data = [
        ["Metric", "Value"],
        ["Reporting Window", summary.get("period", "daily").upper()],
        ["Total Security Alerts", str(summary.get("total_alerts", 0))],
        ["Critical Alerts", str(summary.get("critical_alerts", 0))],
        ["High Alerts", str(summary.get("high_alerts", 0))],
        ["Average Risk Score", f"{summary.get('avg_risk_score', 0)} / 100"],
        ["Dominant Attack Vector", str(summary.get("top_vector", "N/A"))],
    ]
    kpi_table = Table(kpi_data, colWidths=[220, 260])
    kpi_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f766e")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
            ("PADDING", (0, 0), (-1, -1), 6),
        ])
    )
    elements.append(kpi_table)
    elements.append(Spacer(1, 16))

    elements.append(Paragraph("Recent Security Incidents", styles["Heading3"]))
    inc_rows = [["ID", "Severity", "Source IP", "Module", "Title"]]
    for item in summary.get("recent_alerts", [])[:12]:
        inc_rows.append([
            str(item["id"]),
            item["severity"],
            item["source_ip"],
            item["module"][:22],
            item["title"][:36],
        ])
    inc_table = Table(inc_rows, colWidths=[35, 65, 95, 130, 175])
    inc_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
            ("PADDING", (0, 0), (-1, -1), 5),
        ])
    )
    elements.append(inc_table)

    doc.build(elements)
    return buf.getvalue()
