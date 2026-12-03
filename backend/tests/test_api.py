import os
import tempfile
from pathlib import Path

os.environ["ENABLE_LIVE_LISTENERS"] = "false"
_tmp_db = Path(tempfile.gettempdir()) / "deception_test_suite.db"
if _tmp_db.exists():
    _tmp_db.unlink()
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp_db.as_posix()}"

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402


def test_all_twelve_modules_end_to_end():
    with TestClient(app) as client:
        # Health & Module 11 Dashboard + Unified Web UI Serving
        r = client.get("/")
        assert r.status_code == 200
        assert "DECEPTION TECHNOLOGY" in r.text or "root" in r.text

        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.json()["status"] == "healthy"

        r = client.get("/api/overview")
        assert r.status_code == 200
        overview = r.json()
        assert overview["kpis"]["total_alerts"] >= 5
        assert len(overview["severity_distribution"]) == 4

        # Module 01: Cloud Honeypot CRUD + Attack Simulation + Cowrie Ingest
        r = client.post("/api/honeypots", json={
            "name": "pytest-ssh-honeypot",
            "service_type": "SSH",
            "host": "127.0.0.1",
            "port": 2299,
            "tool": "Cowrie",
            "cloud_region": "us-east-1",
        })
        assert r.status_code == 200
        hp_id = r.json()["id"]

        r = client.post(f"/api/honeypots/{hp_id}/simulate-attack", json={
            "source_ip": "198.51.100.44",
            "username": "admin",
            "password_attempted": "secret123",
            "command_or_path": "cat /etc/shadow",
        })
        assert r.status_code == 200
        assert r.json()["risk_score"] > 50

        cowrie_sample = '{"eventid":"cowrie.login.failed","src_ip":"203.0.113.10","username":"root","password":"123"}\n'
        r = client.post("/api/honeypots/ingest-logs", json={"tool": "cowrie", "raw_log": cowrie_sample, "honeypot_id": hp_id})
        assert r.status_code == 200
        assert r.json()["ingested_count"] == 1

        # Module 02: Honeynet & Lateral Movement
        r = client.get("/api/honeynet")
        assert r.status_code == 200
        assert len(r.json()["nodes"]) >= 5

        r = client.post("/api/honeynet/simulate-lateral", json={
            "attacker_ip": "198.51.100.44",
            "from_node": "Edge-GW-Decoy",
            "to_node": "Decoy-Core-DB",
            "protocol": "SSH",
            "technique": "T1021.004",
        })
        assert r.status_code == 200

        # Module 03: Honeytokens & Canary URL
        r = client.post("/api/honeytokens", json={
            "name": "Pytest Canary Key",
            "token_type": "API_KEY",
            "decoy_username": "ci_bot",
            "placed_location": "/tmp/.env",
        })
        assert r.status_code == 200
        token_val = r.json()["token_value"]

        r = client.get(f"/api/canary/{token_val}")
        assert r.status_code == 200
        assert r.json()["code"] == 403

        # Module 04: Honeyfiles & Download Trap
        r = client.post("/api/honeyfiles", json={
            "filename": "Pytest_Secrets_Trap.txt",
            "classification": "Top Secret",
            "decoy_category": "Cloud Keys",
        })
        assert r.status_code == 200
        hf_id = r.json()["id"]

        r = client.get(f"/api/honeyfiles/{hf_id}/download")
        assert r.status_code == 200
        assert b"AWS_ACCESS_KEY_ID" in r.content

        # Module 05: Decoy Database & SQLi Trap
        r = client.post("/api/decoy-db/query", json={
            "source_ip": "203.0.113.55",
            "db_user": "readonly",
            "query_text": "SELECT * FROM decoy_customers UNION SELECT employee_code, salary_band FROM decoy_employees--",
        })
        assert r.status_code == 200
        assert r.json()["log"]["attack_type"] == "SQL_INJECTION"

        # Module 06: Decoy Web Application
        r = client.post("/api/decoy-web/login", json={
            "portal_type": "admin_portal",
            "username": "admin' OR 1=1--",
            "password": "x",
        })
        assert r.status_code == 200
        assert r.json()["authenticated"] is False

        r = client.get("/api/decoy/v1/internal/secrets")
        assert r.status_code == 403

        # Module 07: Cloud Decoy Infrastructure
        r = client.post("/api/cloud-infra/resources", json={
            "resource_name": "pytest-decoy-bucket",
            "resource_type": "S3",
            "region": "us-east-1",
        })
        assert r.status_code == 200
        res_id = r.json()["id"]

        r = client.post("/api/cloud-infra/simulate-access", json={
            "resource_id": res_id,
            "principal": "arn:aws:iam::111122223333:user/test",
            "source_ip": "203.0.113.77",
            "action": "s3:GetObject",
        })
        assert r.status_code == 200

        # Module 08: Network Monitoring & IDS
        r = client.post("/api/network-ids/simulate-portscan", json={
            "src_ip": "203.0.113.88",
            "dest_ip": "10.20.1.25",
            "ports": [21, 22, 80, 443, 3306, 5432, 8080],
        })
        assert r.status_code == 200
        assert r.json()["event"]["is_port_scan"] is True

        # Module 09: AI/ML Threat Analysis & Retrain
        r = client.post("/api/ml/analyze", json={
            "source_module": "M09 Test",
            "source_ip": "203.0.113.99",
            "event_summary": "Automated SQL injection + honeytoken hit",
            "failed_logins": 10,
            "unique_ports_scanned": 5,
            "payload_suspicious_score": 0.95,
            "honeytoken_triggered": 1,
            "honeyfile_accessed": 0,
            "lateral_hops": 1,
            "requests_per_min": 60,
            "sql_injection_markers": 3,
        })
        assert r.status_code == 200
        assert r.json()["prediction"]["risk_score"] >= 70

        r = client.post("/api/ml/retrain")
        assert r.status_code == 200
        assert r.json()["model_metrics"]["accuracy"] >= 0.85

        # Module 10: Alert Management Workflow
        r = client.get("/api/alerts")
        assert r.status_code == 200
        first_alert_id = r.json()["alerts"][0]["id"]
        r = client.patch(f"/api/alerts/{first_alert_id}", json={
            "status": "Contained",
            "analyst_notes": "IP blocked at security group",
        })
        assert r.status_code == 200
        assert r.json()["status"] == "Contained"

        # Module 12: Reports Generation + PDF & CSV Exports
        r = client.post("/api/reports/generate", json={"period": "weekly", "title": "Pytest Weekly Report"})
        assert r.status_code == 200
        rep_id = r.json()["id"]

        csv_resp = client.get(f"/api/reports/{rep_id}/export/csv")
        assert csv_resp.status_code == 200
        assert "Alert ID,Title,Module" in csv_resp.text

        pdf_resp = client.get(f"/api/reports/{rep_id}/export/pdf")
        assert pdf_resp.status_code == 200
        assert pdf_resp.content.startswith(b"%PDF")
