import json
from typing import Any, Dict, List


def parse_suricata_eve(raw_text: str) -> List[Dict[str, Any]]:
    """Parse Suricata eve.json lines into normalized NetworkEvent dictionaries."""
    events: List[Dict[str, Any]] = []
    for line in raw_text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue

        alert = obj.get("alert", {})
        sev_num = int(alert.get("severity", 2) or 2)
        if sev_num == 1:
            severity = "Critical"
        elif sev_num == 2:
            severity = "High"
        else:
            severity = "Medium"

        sig = alert.get("signature") or f"Suricata {obj.get('event_type', 'flow')}"
        is_scan = "scan" in sig.lower() or "nmap" in sig.lower() or "recon" in sig.lower()
        events.append(
            {
                "source_tool": "Suricata",
                "src_ip": obj.get("src_ip", "0.0.0.0"),
                "src_port": int(obj.get("src_port", 0) or 0),
                "dest_ip": obj.get("dest_ip", "0.0.0.0"),
                "dest_port": int(obj.get("dest_port", 0) or 0),
                "protocol": str(obj.get("proto", "TCP")).upper(),
                "signature": sig[:200],
                "bytes_transferred": int(obj.get("flow", {}).get("bytes_toserver", 0) or 0),
                "is_port_scan": is_scan,
                "severity": severity,
                "raw_summary": json.dumps(obj)[:1000],
            }
        )
    return events


def parse_zeek_log(raw_text: str) -> List[Dict[str, Any]]:
    """Parse Zeek conn.log / http.log / ssh.log (TSV with #fields header or JSON lines)."""
    events: List[Dict[str, Any]] = []
    fields: List[str] = []

    for line in raw_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#fields"):
            parts = line.split()
            fields = parts[1:]
            continue
        if line.startswith("#"):
            continue

        if line.startswith("{"):
            try:
                obj = json.loads(line)
                src_ip = obj.get("id.orig_h", obj.get("src_ip", "0.0.0.0"))
                dest_ip = obj.get("id.resp_h", obj.get("dest_ip", "0.0.0.0"))
                dest_port = int(obj.get("id.resp_p", obj.get("dest_port", 0)) or 0)
                proto = str(obj.get("proto", "TCP")).upper()
                conn_state = obj.get("conn_state", "SF")
                is_scan = conn_state in ("S0", "REJ", "RSTO")
                events.append(
                    {
                        "source_tool": "Zeek",
                        "src_ip": src_ip,
                        "src_port": int(obj.get("id.orig_p", 0) or 0),
                        "dest_ip": dest_ip,
                        "dest_port": dest_port,
                        "protocol": proto,
                        "signature": f"Zeek {proto} state={conn_state} service={obj.get('service', 'unknown')}",
                        "bytes_transferred": int(obj.get("orig_bytes", 0) or 0),
                        "is_port_scan": is_scan,
                        "severity": "High" if is_scan else "Medium",
                        "raw_summary": line[:1000],
                    }
                )
            except json.JSONDecodeError:
                continue
            continue

        # TSV Zeek line
        cols = line.split("\t")
        if len(cols) < 5:
            cols = line.split()
        if fields and len(cols) >= len(fields):
            row = dict(zip(fields, cols))
            src_ip = row.get("id.orig_h", "0.0.0.0")
            src_port = int(row.get("id.orig_p", 0) or 0) if str(row.get("id.orig_p", "0")).isdigit() else 0
            dest_ip = row.get("id.resp_h", "0.0.0.0")
            dest_port = int(row.get("id.resp_p", 0) or 0) if str(row.get("id.resp_p", "0")).isdigit() else 0
            proto = str(row.get("proto", "TCP")).upper()
            conn_state = row.get("conn_state", "SF")
            orig_bytes = row.get("orig_bytes", "0")
            bytes_val = int(orig_bytes) if str(orig_bytes).isdigit() else 0
            is_scan = conn_state in ("S0", "REJ")
            events.append(
                {
                    "source_tool": "Zeek",
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dest_ip": dest_ip,
                    "dest_port": dest_port,
                    "protocol": proto,
                    "signature": f"Zeek conn state={conn_state} service={row.get('service', '-')}",
                    "bytes_transferred": bytes_val,
                    "is_port_scan": is_scan,
                    "severity": "High" if is_scan else "Medium",
                    "raw_summary": line[:1000],
                }
            )
    return events
