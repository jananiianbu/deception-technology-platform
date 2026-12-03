from collections import Counter
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    CloudDecoyResource,
    Honeyfile,
    HoneynetNode,
    Honeypot,
    HoneypotEvent,
    Honeytoken,
    NetworkEvent,
    SecurityAlert,
    ThreatAnalysis,
)
from app.services.honeypot_runtime import live_honeypot_manager

router = APIRouter(prefix="/api/overview", tags=["Module 11 - Centralized Security Dashboard"])


@router.get("")
def get_dashboard_overview(db: Session = Depends(get_db)):
    alerts = db.query(SecurityAlert).order_by(SecurityAlert.created_at.desc()).all()
    honeypots = db.query(Honeypot).all()
    honeytokens = db.query(Honeytoken).all()
    honeyfiles = db.query(Honeyfile).all()
    cloud_resources = db.query(CloudDecoyResource).all()
    honeynet_nodes = db.query(HoneynetNode).all()
    hp_events = db.query(HoneypotEvent).all()
    net_events = db.query(NetworkEvent).all()
    analyses = db.query(ThreatAnalysis).order_by(ThreatAnalysis.created_at.desc()).all()

    sev_counts = Counter(a.severity for a in alerts)
    severity_distribution = [
        {"name": sev, "value": sev_counts.get(sev, 0)}
        for sev in ["Critical", "High", "Medium", "Low"]
    ]

    module_counts = Counter(a.module_name for a in alerts)
    attacks_by_module = [
        {"module": mod.replace(" Management", "").replace(" Monitoring", ""), "count": cnt}
        for mod, cnt in module_counts.most_common(8)
    ]

    # Build 8-bucket attack timeline over recent hours
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    timeline = []
    for i in range(7, -1, -1):
        slot_end = now - timedelta(hours=i)
        slot_start = slot_end - timedelta(hours=1)
        label = slot_end.strftime("%H:%M")
        cnt_alerts = sum(1 for a in alerts if slot_start <= a.created_at <= slot_end)
        cnt_hp = sum(1 for e in hp_events if slot_start <= e.created_at <= slot_end)
        cnt_net = sum(1 for n in net_events if slot_start <= n.created_at <= slot_end)
        timeline.append({
            "time": label,
            "alerts": cnt_alerts,
            "honeypot_hits": cnt_hp,
            "network_events": cnt_net,
        })

    avg_risk = round(sum(a.risk_score for a in alerts) / len(alerts), 1) if alerts else 0.0
    open_alerts = sum(1 for a in alerts if a.status in ("Open", "Investigating"))

    active_decoys = [
        {"category": "Cloud Honeypots", "active": sum(1 for h in honeypots if h.status == "active"), "total": len(honeypots)},
        {"category": "Honeynet Nodes", "active": sum(1 for n in honeynet_nodes if n.status == "online"), "total": len(honeynet_nodes)},
        {"category": "Armed Honeytokens", "active": sum(1 for t in honeytokens if t.status != "revoked"), "total": len(honeytokens)},
        {"category": "Monitored Honeyfiles", "active": len(honeyfiles), "total": len(honeyfiles)},
        {"category": "AWS Cloud Decoys", "active": len(cloud_resources), "total": len(cloud_resources)},
    ]

    return {
        "kpis": {
            "total_alerts": len(alerts),
            "open_incidents": open_alerts,
            "critical_alerts": sev_counts.get("Critical", 0),
            "avg_risk_score": avg_risk,
            "active_honeypots": sum(1 for h in honeypots if h.status == "active"),
            "triggered_tokens": sum(1 for t in honeytokens if t.trigger_count > 0),
            "total_events": len(hp_events) + len(net_events) + len(alerts),
        },
        "severity_distribution": severity_distribution,
        "attacks_by_module": attacks_by_module,
        "timeline": timeline,
        "active_decoys": active_decoys,
        "live_listeners": live_honeypot_manager.status(),
        "recent_events": [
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
            for a in alerts[:10]
        ],
        "recent_ml_insights": [
            {
                "id": t.id,
                "predicted_category": t.predicted_category,
                "risk_score": t.risk_score,
                "mitre_technique": t.mitre_technique,
                "source_ip": t.source_ip,
            }
            for t in analyses[:5]
        ],
    }
