import asyncio
import csv
import io
import json
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.config import settings
from app.database import SessionLocal
from app.models import Honeypot, HoneypotEvent, ThreatAnalysis
from app.services.alert_hub import create_and_broadcast_alert
from app.services.ml_engine import ml_engine


def parse_cowrie_logs(raw_text: str) -> List[Dict[str, Any]]:
    """Parse Cowrie JSON-lines (cowrie.json) output into normalized honeypot events."""
    events: List[Dict[str, Any]] = []
    for line in raw_text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue

        event_id = obj.get("eventid", "cowrie.session.connect")
        src_ip = obj.get("src_ip", "0.0.0.0")
        src_port = int(obj.get("src_port", 0) or 0)
        username = obj.get("username", "")
        password = obj.get("password", "")
        cmd = obj.get("input", obj.get("url", event_id))
        events.append(
            {
                "source_ip": src_ip,
                "source_port": src_port,
                "username": username,
                "password_attempted": password,
                "command_or_path": str(cmd)[:500],
                "user_agent": obj.get("version", "Cowrie-SSH"),
                "payload": json.dumps(obj)[:1000],
                "tool_source": "cowrie",
            }
        )
    return events


def parse_heralding_logs(raw_text: str) -> List[Dict[str, Any]]:
    """Parse Heralding auth CSV or JSON lines into normalized honeypot events."""
    events: List[Dict[str, Any]] = []
    stripped = raw_text.strip()
    if not stripped:
        return events

    if stripped.startswith("{") or stripped.startswith("["):
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                events.append(
                    {
                        "source_ip": obj.get("source_ip", "0.0.0.0"),
                        "source_port": int(obj.get("source_port", 0) or 0),
                        "username": obj.get("username", ""),
                        "password_attempted": obj.get("password", ""),
                        "command_or_path": f"protocol:{obj.get('protocol', 'ssh')}",
                        "user_agent": "Heralding",
                        "payload": json.dumps(obj)[:1000],
                        "tool_source": "heralding",
                    }
                )
            except json.JSONDecodeError:
                continue
        return events

    reader = csv.DictReader(io.StringIO(stripped))
    for row in reader:
        events.append(
            {
                "source_ip": row.get("source_ip", "0.0.0.0"),
                "source_port": int(row.get("source_port", 0) or 0),
                "username": row.get("username", ""),
                "password_attempted": row.get("password", ""),
                "command_or_path": f"protocol:{row.get('protocol', 'ssh')}",
                "user_agent": "Heralding",
                "payload": json.dumps(row)[:1000],
                "tool_source": "heralding",
            }
        )
    return events


def record_honeypot_event(
    db: Session,
    *,
    honeypot: Optional[Honeypot],
    source_ip: str,
    source_port: int = 0,
    username: str = "",
    password_attempted: str = "",
    command_or_path: str = "",
    user_agent: str = "",
    payload: str = "",
    tool_source: str = "simulator",
) -> HoneypotEvent:
    suspicious_markers = any(
        k in (command_or_path + " " + payload).lower()
        for k in ["wget", "curl", "shadow", "passwd", "chmod", "bash", "/.env", "wp-login", "admin", "select", "union"]
    )
    ml_res = ml_engine.predict(
        {
            "failed_logins": 14 if username or password_attempted else 2,
            "unique_ports_scanned": 2,
            "payload_suspicious_score": 0.88 if suspicious_markers else 0.55,
            "honeytoken_triggered": 0,
            "honeyfile_accessed": 0,
            "lateral_hops": 1 if suspicious_markers else 0,
            "requests_per_min": 42.0,
            "sql_injection_markers": 1 if "union" in command_or_path.lower() or "select" in command_or_path.lower() else 0,
        }
    )

    ev = HoneypotEvent(
        honeypot_id=honeypot.id if honeypot else None,
        source_ip=source_ip,
        source_port=source_port,
        username=username,
        password_attempted=password_attempted,
        command_or_path=command_or_path[:500],
        user_agent=user_agent[:255],
        payload=payload[:1500],
        tool_source=tool_source,
        risk_score=ml_res["risk_score"],
        severity=ml_res["severity"],
    )
    db.add(ev)
    if honeypot:
        honeypot.interactions_count = (honeypot.interactions_count or 0) + 1

    analysis = ThreatAnalysis(
        source_module="M01 Cloud Honeypot",
        source_ip=source_ip,
        event_summary=f"[{tool_source}] {command_or_path or 'Auth attempt'} user={username or 'N/A'}",
        predicted_category=ml_res["predicted_category"],
        confidence=ml_res["confidence"],
        anomaly_score=ml_res["anomaly_score"],
        risk_score=ml_res["risk_score"],
        severity=ml_res["severity"],
        mitre_tactic=ml_res["mitre_tactic"],
        mitre_technique=ml_res["mitre_technique"],
        kill_chain_stage=ml_res["kill_chain_stage"],
        features_json=json.dumps(ml_res["features"]),
    )
    db.add(analysis)
    db.commit()
    db.refresh(ev)

    create_and_broadcast_alert(
        db,
        title=f"Honeypot Intrusion ({honeypot.name if honeypot else tool_source})",
        description=f"Unauthorized {honeypot.service_type if honeypot else 'Decoy'} interaction from {source_ip} "
        f"(user='{username}', target='{command_or_path or 'login'}'). ML classified as {ml_res['predicted_category']}.",
        module_code="M01",
        module_name="Cloud Honeypot Management",
        source_ip=source_ip,
        severity=ml_res["severity"],
        risk_score=ml_res["risk_score"],
    )
    return ev


class LiveHoneypotManager:
    """Runs real async TCP SSH banner & HTTP decoy listeners inside FastAPI's event loop."""

    def __init__(self):
        self.ssh_server: Optional[asyncio.AbstractServer] = None
        self.http_server: Optional[asyncio.AbstractServer] = None
        self.running = False
        self.ssh_error: str = ""
        self.http_error: str = ""

    async def _handle_ssh_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername") or ("127.0.0.1", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        captured = ""
        try:
            writer.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
            await writer.drain()
            try:
                data = await asyncio.wait_for(reader.read(512), timeout=2.5)
                captured = data.decode("utf-8", errors="ignore").strip()
            except asyncio.TimeoutError:
                captured = "Banner grab / SSH handshake probe"
            writer.write(b"Permission denied (publickey,password).\r\n")
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

        db = SessionLocal()
        try:
            hp = db.query(Honeypot).filter(Honeypot.service_type == "SSH").first()
            record_honeypot_event(
                db,
                honeypot=hp,
                source_ip=src_ip,
                source_port=src_port,
                username="root",
                password_attempted="***",
                command_or_path="SSH Socket Probe",
                user_agent=captured[:120] or "SSH-Client",
                payload=captured,
                tool_source="live_ssh",
            )
        finally:
            db.close()

    async def _handle_http_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername") or ("127.0.0.1", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        req_text = ""
        path = "/"
        method = "GET"
        user_agent = "Unknown"
        try:
            raw = await asyncio.wait_for(reader.read(2048), timeout=2.5)
            req_text = raw.decode("utf-8", errors="ignore")
            lines = req_text.splitlines()
            if lines:
                parts = lines[0].split(" ")
                if len(parts) >= 2:
                    method, path = parts[0], parts[1]
            for ln in lines[1:]:
                if ln.lower().startswith("user-agent:"):
                    user_agent = ln.split(":", 1)[1].strip()
            body = (
                "<!doctype html><html><head><title>Corp Internal Gateway</title></head>"
                "<body><h2>Enterprise Admin Sign-In</h2>"
                "<form method='POST' action='/login'><input name='user'/><input type='password' name='pass'/>"
                "<button type='submit'>Login</button></form></body></html>"
            )
            resp = (
                "HTTP/1.1 200 OK\r\n"
                "Server: Apache/2.4.52 (Ubuntu)\r\n"
                "Content-Type: text/html; charset=utf-8\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}"
            )
            writer.write(resp.encode("utf-8"))
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

        if req_text:
            db = SessionLocal()
            try:
                hp = db.query(Honeypot).filter(Honeypot.service_type == "HTTP").first()
                record_honeypot_event(
                    db,
                    honeypot=hp,
                    source_ip=src_ip,
                    source_port=src_port,
                    username="",
                    password_attempted="",
                    command_or_path=f"{method} {path}",
                    user_agent=user_agent,
                    payload=req_text[:1000],
                    tool_source="live_http",
                )
            finally:
                db.close()

    async def start(self):
        if not settings.ENABLE_LIVE_LISTENERS or self.running:
            return
        try:
            self.ssh_server = await asyncio.start_server(
                self._handle_ssh_client,
                settings.SSH_HONEYPOT_HOST,
                settings.SSH_HONEYPOT_PORT,
            )
        except Exception as exc:
            self.ssh_error = str(exc)

        try:
            self.http_server = await asyncio.start_server(
                self._handle_http_client,
                settings.HTTP_HONEYPOT_HOST,
                settings.HTTP_HONEYPOT_PORT,
            )
        except Exception as exc:
            self.http_error = str(exc)

        self.running = bool(self.ssh_server or self.http_server)

    async def stop(self):
        if self.ssh_server:
            self.ssh_server.close()
            await self.ssh_server.wait_closed()
            self.ssh_server = None
        if self.http_server:
            self.http_server.close()
            await self.http_server.wait_closed()
            self.http_server = None
        self.running = False

    def status(self) -> Dict[str, Any]:
        return {
            "enabled": settings.ENABLE_LIVE_LISTENERS,
            "running": self.running,
            "ssh_listener": {
                "active": self.ssh_server is not None,
                "host": settings.SSH_HONEYPOT_HOST,
                "port": settings.SSH_HONEYPOT_PORT,
                "error": self.ssh_error,
            },
            "http_listener": {
                "active": self.http_server is not None,
                "host": settings.HTTP_HONEYPOT_HOST,
                "port": settings.HTTP_HONEYPOT_PORT,
                "error": self.http_error,
            },
        }


live_honeypot_manager = LiveHoneypotManager()
