import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sqlalchemy.orm import Session

from app.config import settings
from app.models import ThreatAnalysis

FEATURE_COLUMNS = [
    "failed_logins",
    "unique_ports_scanned",
    "payload_suspicious_score",
    "honeytoken_triggered",
    "honeyfile_accessed",
    "lateral_hops",
    "requests_per_min",
    "sql_injection_markers",
]

ATTACK_LABELS = [
    "Normal Telemetry",
    "Credential Brute Force",
    "Port Scan & Recon",
    "SQL Injection & Exfiltration",
    "Honeytoken / Honeyfile Compromise",
    "Lateral Movement & C2",
]

MITRE_MAP = {
    "Normal Telemetry": ("None", "T0000 Benign Activity", "Baseline"),
    "Credential Brute Force": ("Credential Access", "T1110 Brute Force", "Weaponization / Delivery"),
    "Port Scan & Recon": ("Discovery", "T1046 Network Service Discovery", "Reconnaissance"),
    "SQL Injection & Exfiltration": ("Initial Access / Exfiltration", "T1190 Exploit Public-Facing App", "Exploitation"),
    "Honeytoken / Honeyfile Compromise": ("Credential Access / Collection", "T1552 Unsecured Credentials", "Actions on Objectives"),
    "Lateral Movement & C2": ("Lateral Movement", "T1021 Remote Services", "Lateral Movement"),
}


def _generate_training_dataframe(seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    rows: List[Dict[str, Any]] = []

    # 0: Normal Telemetry
    for _ in range(120):
        rows.append({
            "failed_logins": int(rng.integers(0, 2)),
            "unique_ports_scanned": int(rng.integers(1, 3)),
            "payload_suspicious_score": float(rng.uniform(0.0, 0.2)),
            "honeytoken_triggered": 0,
            "honeyfile_accessed": 0,
            "lateral_hops": 0,
            "requests_per_min": float(rng.uniform(1, 18)),
            "sql_injection_markers": 0,
            "label": "Normal Telemetry",
        })

    # 1: Credential Brute Force
    for _ in range(120):
        rows.append({
            "failed_logins": int(rng.integers(8, 95)),
            "unique_ports_scanned": int(rng.integers(1, 4)),
            "payload_suspicious_score": float(rng.uniform(0.35, 0.78)),
            "honeytoken_triggered": 0,
            "honeyfile_accessed": 0,
            "lateral_hops": int(rng.integers(0, 2)),
            "requests_per_min": float(rng.uniform(25, 160)),
            "sql_injection_markers": 0,
            "label": "Credential Brute Force",
        })

    # 2: Port Scan & Recon
    for _ in range(120):
        rows.append({
            "failed_logins": int(rng.integers(0, 4)),
            "unique_ports_scanned": int(rng.integers(10, 65)),
            "payload_suspicious_score": float(rng.uniform(0.25, 0.65)),
            "honeytoken_triggered": 0,
            "honeyfile_accessed": 0,
            "lateral_hops": int(rng.integers(0, 2)),
            "requests_per_min": float(rng.uniform(40, 280)),
            "sql_injection_markers": 0,
            "label": "Port Scan & Recon",
        })

    # 3: SQL Injection & Exfiltration
    for _ in range(120):
        rows.append({
            "failed_logins": int(rng.integers(0, 6)),
            "unique_ports_scanned": int(rng.integers(1, 5)),
            "payload_suspicious_score": float(rng.uniform(0.7, 1.0)),
            "honeytoken_triggered": 0,
            "honeyfile_accessed": int(rng.integers(0, 2)),
            "lateral_hops": 0,
            "requests_per_min": float(rng.uniform(15, 110)),
            "sql_injection_markers": int(rng.integers(1, 6)),
            "label": "SQL Injection & Exfiltration",
        })

    # 4: Honeytoken / Honeyfile Compromise
    for _ in range(120):
        rows.append({
            "failed_logins": int(rng.integers(1, 15)),
            "unique_ports_scanned": int(rng.integers(1, 6)),
            "payload_suspicious_score": float(rng.uniform(0.6, 0.99)),
            "honeytoken_triggered": int(rng.integers(0, 2)),
            "honeyfile_accessed": int(rng.integers(0, 2)),
            "lateral_hops": int(rng.integers(0, 2)),
            "requests_per_min": float(rng.uniform(5, 60)),
            "sql_injection_markers": 0,
            "label": "Honeytoken / Honeyfile Compromise",
        })
        if rows[-1]["honeytoken_triggered"] == 0 and rows[-1]["honeyfile_accessed"] == 0:
            rows[-1]["honeytoken_triggered"] = 1

    # 5: Lateral Movement & C2
    for _ in range(120):
        rows.append({
            "failed_logins": int(rng.integers(3, 25)),
            "unique_ports_scanned": int(rng.integers(4, 22)),
            "payload_suspicious_score": float(rng.uniform(0.65, 1.0)),
            "honeytoken_triggered": int(rng.integers(0, 2)),
            "honeyfile_accessed": int(rng.integers(0, 2)),
            "lateral_hops": int(rng.integers(2, 7)),
            "requests_per_min": float(rng.uniform(20, 140)),
            "sql_injection_markers": 0,
            "label": "Lateral Movement & C2",
        })

    return pd.DataFrame(rows)


class ThreatMLEngine:
    def __init__(self):
        self.artifacts_dir = Path(settings.ML_ARTIFACTS_DIR)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.bundle_path = self.artifacts_dir / "deception_ml_bundle.joblib"
        self.classifier: Optional[Pipeline] = None
        self.anomaly_detector: Optional[IsolationForest] = None
        self.metrics: Dict[str, Any] = {}
        self.load_or_train()

    def load_or_train(self):
        if self.bundle_path.exists():
            try:
                bundle = joblib.load(self.bundle_path)
                self.classifier = bundle["classifier"]
                self.anomaly_detector = bundle["anomaly_detector"]
                self.metrics = bundle["metrics"]
                return
            except Exception:
                pass
        self.train()

    def train(self, extra_rows: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        df = _generate_training_dataframe()
        if extra_rows:
            extra_df = pd.DataFrame(extra_rows)
            df = pd.concat([df, extra_df], ignore_index=True)

        X = df[FEATURE_COLUMNS]
        y = df["label"]

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )

        clf = Pipeline([
            ("scaler", StandardScaler()),
            ("rf", RandomForestClassifier(n_estimators=140, max_depth=12, random_state=42)),
        ])
        clf.fit(X_train, y_train)

        y_pred = clf.predict(X_test)
        acc = float(accuracy_score(y_test, y_pred))
        f1 = float(f1_score(y_test, y_pred, average="weighted"))

        # Fit anomaly detector on normal baseline traffic
        normal_df = df[df["label"] == "Normal Telemetry"][FEATURE_COLUMNS]
        iso = IsolationForest(contamination=0.05, random_state=42)
        iso.fit(normal_df)

        rf_model = clf.named_steps["rf"]
        importances = {
            col: round(float(imp), 4)
            for col, imp in zip(FEATURE_COLUMNS, rf_model.feature_importances_)
        }

        self.classifier = clf
        self.anomaly_detector = iso
        self.metrics = {
            "model_type": "RandomForestClassifier + IsolationForest",
            "training_samples": int(len(df)),
            "accuracy": round(acc, 4),
            "f1_weighted": round(f1, 4),
            "classes": ATTACK_LABELS,
            "feature_importances": importances,
        }

        joblib.dump(
            {
                "classifier": self.classifier,
                "anomaly_detector": self.anomaly_detector,
                "metrics": self.metrics,
            },
            self.bundle_path,
        )
        return self.metrics

    def retrain_from_db(self, db: Session) -> Dict[str, Any]:
        analyses = db.query(ThreatAnalysis).all()
        extra_rows = []
        for item in analyses:
            try:
                feats = json.loads(item.features_json or "{}")
                if all(k in feats for k in FEATURE_COLUMNS) and item.predicted_category in ATTACK_LABELS:
                    row = {k: feats[k] for k in FEATURE_COLUMNS}
                    row["label"] = item.predicted_category
                    extra_rows.append(row)
            except Exception:
                continue
        return self.train(extra_rows=extra_rows if extra_rows else None)

    def predict(self, features: Dict[str, Any]) -> Dict[str, Any]:
        row = {col: float(features.get(col, 0)) for col in FEATURE_COLUMNS}
        input_df = pd.DataFrame([row])[FEATURE_COLUMNS]

        predicted_label = str(self.classifier.predict(input_df)[0])
        proba = self.classifier.predict_proba(input_df)[0]
        confidence = float(np.max(proba))

        # IsolationForest decision_function: negative => anomalous
        raw_iso = float(self.anomaly_detector.decision_function(input_df)[0])
        anomaly_score = round(float(np.clip((0.25 - raw_iso) / 0.55, 0.0, 1.0)), 4)

        # Weighted Risk Score (0-100)
        base_risk = 12.0 if predicted_label == "Normal Telemetry" else 52.0
        signal_boost = (
            min(row["failed_logins"] * 0.6, 15.0)
            + min(row["unique_ports_scanned"] * 0.55, 14.0)
            + row["payload_suspicious_score"] * 18.0
            + row["honeytoken_triggered"] * 28.0
            + row["honeyfile_accessed"] * 24.0
            + min(row["lateral_hops"] * 7.5, 22.0)
            + min(row["sql_injection_markers"] * 8.0, 20.0)
            + anomaly_score * 16.0
        )
        risk_score = round(float(np.clip(base_risk + signal_boost * 0.55, 5.0, 99.5)), 2)

        if risk_score >= 85:
            severity = "Critical"
        elif risk_score >= 65:
            severity = "High"
        elif risk_score >= 40:
            severity = "Medium"
        else:
            severity = "Low"

        tactic, technique, kill_chain = MITRE_MAP.get(
            predicted_label, ("Discovery", "T1082 System Information Discovery", "Reconnaissance")
        )

        return {
            "predicted_category": predicted_label,
            "confidence": round(confidence, 4),
            "anomaly_score": anomaly_score,
            "risk_score": risk_score,
            "severity": severity,
            "mitre_tactic": tactic,
            "mitre_technique": technique,
            "kill_chain_stage": kill_chain,
            "features": row,
        }


ml_engine = ThreatMLEngine()
