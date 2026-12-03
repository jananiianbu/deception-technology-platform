import asyncio
import json
from typing import List, Optional
from fastapi import WebSocket
from sqlalchemy.orm import Session

from app.models import SecurityAlert
from app.services.cloud_aws import aws_bridge


class AlertWebSocketManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def set_loop(self, loop: asyncio.AbstractEventLoop):
        self._loop = loop

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        stale = []
        payload = json.dumps(message, default=str)
        for conn in list(self.active_connections):
            try:
                await conn.send_text(payload)
            except Exception:
                stale.append(conn)
        for conn in stale:
            self.disconnect(conn)

    def broadcast_threadsafe(self, message: dict):
        if not self.active_connections:
            return
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.broadcast(message))
        except RuntimeError:
            if self._loop and self._loop.is_running():
                asyncio.run_coroutine_threadsafe(self.broadcast(message), self._loop)


ws_manager = AlertWebSocketManager()


def create_and_broadcast_alert(
    db: Session,
    *,
    title: str,
    description: str,
    module_code: str,
    module_name: str,
    source_ip: str = "0.0.0.0",
    severity: str = "High",
    risk_score: float = 75.0,
) -> SecurityAlert:
    alert = SecurityAlert(
        title=title,
        description=description,
        module_code=module_code,
        module_name=module_name,
        source_ip=source_ip,
        severity=severity,
        risk_score=round(float(risk_score), 2),
        status="Open",
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)

    payload = {
        "type": "NEW_SECURITY_ALERT",
        "alert": {
            "id": alert.id,
            "title": alert.title,
            "description": alert.description,
            "module_code": alert.module_code,
            "module_name": alert.module_name,
            "source_ip": alert.source_ip,
            "severity": alert.severity,
            "risk_score": alert.risk_score,
            "status": alert.status,
            "created_at": alert.created_at.isoformat(),
        },
    }

    aws_bridge.publish_sqs_alert(payload["alert"])
    aws_bridge.put_cloudwatch_metric(f"Alerts_{severity}", 1.0)
    ws_manager.broadcast_threadsafe(payload)
    return alert
