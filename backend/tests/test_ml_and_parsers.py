from app.services.honeypot_runtime import parse_cowrie_logs, parse_heralding_logs
from app.services.ids_parser import parse_suricata_eve, parse_zeek_log
from app.services.ml_engine import ThreatMLEngine
from app.services.report_generator import render_report_csv, render_report_pdf


def test_ml_engine_classifications():
    engine = ThreatMLEngine()
    assert engine.metrics["accuracy"] >= 0.90

    sqli = engine.predict({
        "failed_logins": 2,
        "unique_ports_scanned": 2,
        "payload_suspicious_score": 0.95,
        "honeytoken_triggered": 0,
        "honeyfile_accessed": 0,
        "lateral_hops": 0,
        "requests_per_min": 40,
        "sql_injection_markers": 4,
    })
    assert sqli["predicted_category"] == "SQL Injection & Exfiltration"
    assert sqli["severity"] in ("High", "Critical")

    scan = engine.predict({
        "failed_logins": 0,
        "unique_ports_scanned": 35,
        "payload_suspicious_score": 0.45,
        "honeytoken_triggered": 0,
        "honeyfile_accessed": 0,
        "lateral_hops": 0,
        "requests_per_min": 180,
        "sql_injection_markers": 0,
    })
    assert scan["predicted_category"] == "Port Scan & Recon"


def test_cowrie_and_heralding_parsers():
    cowrie = '{"eventid":"cowrie.command.input","src_ip":"1.2.3.4","src_port":5000,"username":"root","input":"ls -la"}\n'
    c_events = parse_cowrie_logs(cowrie)
    assert len(c_events) == 1
    assert c_events[0]["tool_source"] == "cowrie"
    assert c_events[0]["command_or_path"] == "ls -la"

    heralding = "timestamp,source_ip,source_port,protocol,username,password\n2026-12-02,5.6.7.8,4422,ssh,admin,pass123\n"
    h_events = parse_heralding_logs(heralding)
    assert len(h_events) == 1
    assert h_events[0]["source_ip"] == "5.6.7.8"
    assert h_events[0]["username"] == "admin"


def test_suricata_and_zeek_parsers():
    eve = '{"event_type":"alert","src_ip":"9.9.9.9","src_port":1234,"dest_ip":"10.0.0.5","dest_port":22,"proto":"TCP","alert":{"severity":1,"signature":"ET SCAN SSH Brute Force"}}\n'
    s_events = parse_suricata_eve(eve)
    assert len(s_events) == 1
    assert s_events[0]["severity"] == "Critical"
    assert s_events[0]["is_port_scan"] is True

    zeek = "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\n1733.1\tU1\t8.8.4.4\t51234\t10.20.1.5\t443\ttcp\tssl\t0.2\t500\t1200\tS0\n"
    z_events = parse_zeek_log(zeek)
    assert len(z_events) == 1
    assert z_events[0]["source_tool"] == "Zeek"
    assert z_events[0]["is_port_scan"] is True


def test_report_pdf_and_csv_generation():
    summary = {
        "period": "daily",
        "generated_at": "2026-12-02T12:00:00",
        "total_alerts": 2,
        "critical_alerts": 1,
        "high_alerts": 1,
        "avg_risk_score": 88.5,
        "top_vector": "SQL Injection & Exfiltration",
        "recent_alerts": [
            {
                "id": 1,
                "title": "Test Alert",
                "module": "M05 Decoy DB",
                "source_ip": "1.2.3.4",
                "severity": "Critical",
                "risk_score": 94.0,
                "status": "Open",
                "created_at": "2026-12-02T11:55:00",
            }
        ],
    }
    csv_out = render_report_csv(summary)
    assert "Test Alert" in csv_out
    pdf_out = render_report_pdf("Unit Test Security Report", summary)
    assert pdf_out.startswith(b"%PDF")
