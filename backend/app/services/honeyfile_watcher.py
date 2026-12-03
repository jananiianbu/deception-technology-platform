import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from app.config import settings
from app.database import SessionLocal
from app.models import Honeyfile, HoneyfileAccessLog
from app.services.alert_hub import create_and_broadcast_alert


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def build_decoy_file_content(filename: str, classification: str, category: str) -> str:
    stamp = datetime.now(timezone.utc).isoformat()
    if category == "Cloud Keys" or filename.endswith(".pem") or filename.endswith(".env"):
        return (
            f"# {classification} - INTERNAL CLOUD DEPLOYMENT BACKUP ({stamp})\n"
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7DECOY99\n"
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYDECOYKEY\n"
            "AWS_DEFAULT_REGION=us-east-1\n"
            "PROD_DB_URI=postgresql://admin_root:DecoyPass#2026@prod-rds.internal:5432/core_ledger\n"
        )
    if category == "Financials" or filename.endswith(".csv"):
        return (
            "RecordID,Department,AccountRef,BudgetAllocationUSD,Notes\n"
            f"1001,Executive M&A,ACC-9921-DECOY,14500000,{classification} Q4 Acquisition Reserve\n"
            "1002,R&D Cloud Core,ACC-4410-DECOY,3280000,Infrastructure Expansion\n"
            "1003,Security Operations,ACC-7703-DECOY,1950000,Zero-Trust Rollout\n"
        )
    return (
        f"=== {classification} INTERNAL DOCUMENT ===\n"
        f"Title: {filename}\n"
        f"Category: {category}\n"
        f"Generated: {stamp}\n\n"
        "NOTICE: Synthetic deception artifact monitored by Cloud Deception Platform.\n"
        "VPN_GATEWAY=vpn.internal-corp-net.example\n"
        "ADMIN_RECOVERY_CODE=RCV-9910-DECOY-8821\n"
    )


class _HoneyfileFSHandler(FileSystemEventHandler):
    def on_modified(self, event):
        if event.is_directory:
            return
        self._record_fs_event(Path(event.src_path), "MODIFY")

    def on_deleted(self, event):
        if event.is_directory:
            return
        self._record_fs_event(Path(event.src_path), "DELETE")

    def _record_fs_event(self, file_path: Path, event_type: str):
        db = SessionLocal()
        try:
            hf = db.query(Honeyfile).filter(Honeyfile.filename == file_path.name).first()
            if not hf:
                return
            hf.access_count = (hf.access_count or 0) + 1
            hf.integrity_status = "modified" if event_type == "MODIFY" else "accessed"
            hf.last_accessed_by = "local_filesystem_process"
            hf.last_accessed_at = datetime.now(timezone.utc).replace(tzinfo=None)
            if file_path.exists() and event_type == "MODIFY":
                hf.sha256_hash = compute_sha256(file_path)
                hf.size_bytes = file_path.stat().st_size

            log = HoneyfileAccessLog(
                honeyfile_id=hf.id,
                event_type=event_type,
                source_ip="127.0.0.1",
                actor="filesystem_watcher",
                details=f"Real-time OS watchdog detected {event_type} on {hf.filename}",
            )
            db.add(log)
            db.commit()

            create_and_broadcast_alert(
                db,
                title=f"Honeyfile {event_type}: {hf.filename}",
                description=f"Filesystem integrity monitor detected {event_type} on decoy document {hf.filename}.",
                module_code="M04",
                module_name="Honeyfile Monitoring",
                source_ip="127.0.0.1",
                severity="Critical",
                risk_score=93.0,
            )
        finally:
            db.close()


class HoneyfileWatcherService:
    def __init__(self):
        self.vault_dir = Path(settings.HONEYFILES_DIR)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.observer: Optional[Observer] = None

    def start(self):
        if self.observer is not None:
            return
        try:
            self.vault_dir.mkdir(parents=True, exist_ok=True)
            obs = Observer()
            obs.schedule(_HoneyfileFSHandler(), str(self.vault_dir), recursive=False)
            obs.start()
            self.observer = obs
        except Exception:
            self.observer = None

    def stop(self):
        if self.observer is not None:
            self.observer.stop()
            self.observer.join(timeout=2)
            self.observer = None

    def ensure_file_on_disk(self, filename: str, classification: str, category: str, custom_content: Optional[str] = None):
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        safe_name = Path(filename).name
        target = self.vault_dir / safe_name
        if not target.exists() or custom_content is not None:
            content = custom_content if custom_content is not None else build_decoy_file_content(
                safe_name, classification, category
            )
            target.write_text(content, encoding="utf-8")
        return target, compute_sha256(target), target.stat().st_size


honeyfile_watcher = HoneyfileWatcherService()
