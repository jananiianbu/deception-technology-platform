import json
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ThreatAnalysis
from app.schemas import ThreatAnalyzeRequest
from app.services.alert_hub import create_and_broadcast_alert
from app.services.ml_engine import ml_engine

router = APIRouter(prefix="/api/ml", tags=["Module 09 - Intelligent Threat Analysis"])


@router.get("/analyses")
def get_threat_analyses(db: Session = Depends(get_db)):
    items = db.query(ThreatAnalysis).order_by(ThreatAnalysis.created_at.desc()).limit(50).all()
    return {
        "analyses": items,
        "model_metrics": ml_engine.metrics,
    }


@router.post("/analyze")
def analyze_threat(payload: ThreatAnalyzeRequest, db: Session = Depends(get_db)):
    feats = {
        "failed_logins": payload.failed_logins,
        "unique_ports_scanned": payload.unique_ports_scanned,
        "payload_suspicious_score": payload.payload_suspicious_score,
        "honeytoken_triggered": payload.honeytoken_triggered,
        "honeyfile_accessed": payload.honeyfile_accessed,
        "lateral_hops": payload.lateral_hops,
        "requests_per_min": payload.requests_per_min,
        "sql_injection_markers": payload.sql_injection_markers,
    }
    pred = ml_engine.predict(feats)

    record = ThreatAnalysis(
        source_module=payload.source_module,
        source_ip=payload.source_ip,
        event_summary=payload.event_summary,
        predicted_category=pred["predicted_category"],
        confidence=pred["confidence"],
        anomaly_score=pred["anomaly_score"],
        risk_score=pred["risk_score"],
        severity=pred["severity"],
        mitre_tactic=pred["mitre_tactic"],
        mitre_technique=pred["mitre_technique"],
        kill_chain_stage=pred["kill_chain_stage"],
        features_json=json.dumps(pred["features"]),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    if pred["severity"] in ("High", "Critical"):
        create_and_broadcast_alert(
            db,
            title=f"AI/ML Threat Detected: {pred['predicted_category']}",
            description=f"{payload.event_summary} | Risk {pred['risk_score']}/100 | MITRE {pred['mitre_technique']}",
            module_code="M09",
            module_name="Intelligent Threat Analysis",
            source_ip=payload.source_ip,
            severity=pred["severity"],
            risk_score=pred["risk_score"],
        )

    return {"analysis": record, "prediction": pred}


@router.post("/retrain")
def retrain_ml_model(db: Session = Depends(get_db)):
    metrics = ml_engine.retrain_from_db(db)
    return {"status": "retrained", "model_metrics": metrics}
