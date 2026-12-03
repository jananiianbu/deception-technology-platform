import os
import sys
from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


def _resolve_bundle_dir() -> Path:
    """Return PyInstaller _MEIPASS when frozen, otherwise backend/ directory."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent.parent


def _resolve_data_dir() -> Path:
    """Return a writable data directory for DB, honeyfiles, and ML artifacts."""
    if getattr(sys, "frozen", False):
        local_app_data = os.environ.get("LOCALAPPDATA") or str(Path.home())
        data_dir = Path(local_app_data) / "DeceptionTechnology"
        data_dir.mkdir(parents=True, exist_ok=True)
        return data_dir
    return Path(__file__).resolve().parent.parent


BUNDLE_DIR = _resolve_bundle_dir()
DATA_DIR = _resolve_data_dir()


def _resolve_frontend_dist() -> str:
    candidates = [
        BUNDLE_DIR / "frontend_dist",
        BUNDLE_DIR.parent / "frontend" / "dist",
        Path(__file__).resolve().parent.parent.parent / "frontend" / "dist",
    ]
    for cand in candidates:
        if (cand / "index.html").exists():
            return str(cand)
    return str(candidates[0])


class Settings(BaseSettings):
    APP_NAME: str = "Deception Technology Platform"
    ENVIRONMENT: str = "production" if getattr(sys, "frozen", False) else "development"

    # Supports PostgreSQL (e.g. postgresql+psycopg2://...) or SQLite for zero-config standalone run
    DATABASE_URL: str = f"sqlite:///{(DATA_DIR / 'deception_platform.db').as_posix()}"

    # Unified Web Server Host/Port
    SERVER_HOST: str = "0.0.0.0"
    SERVER_PORT: int = 8000

    # Live decoy socket listeners (bound to 0.0.0.0 when running as server software)
    ENABLE_LIVE_LISTENERS: bool = True
    SSH_HONEYPOT_HOST: str = "0.0.0.0" if getattr(sys, "frozen", False) else "127.0.0.1"
    SSH_HONEYPOT_PORT: int = 2222
    HTTP_HONEYPOT_HOST: str = "0.0.0.0" if getattr(sys, "frozen", False) else "127.0.0.1"
    HTTP_HONEYPOT_PORT: int = 8888

    # Writable runtime directories
    HONEYFILES_DIR: str = str(DATA_DIR / "honeyfiles_vault")
    ML_ARTIFACTS_DIR: str = str(DATA_DIR / "ml_artifacts")
    FRONTEND_DIST_DIR: str = _resolve_frontend_dist()

    # AWS Integration (optional; runs local Cloud Simulation Mode if credentials absent)
    AWS_REGION: str = "us-east-1"
    AWS_ACCESS_KEY_ID: str = ""
    AWS_SECRET_ACCESS_KEY: str = ""
    AWS_SQS_QUEUE_URL: str = ""
    AWS_S3_DECOY_BUCKET: str = ""
    AWS_CLOUDWATCH_LOG_GROUP: str = "/deception-platform/security-events"

    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://127.0.0.1:8000,http://localhost:8000"

    model_config = SettingsConfigDict(
        env_file=str(DATA_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


settings = Settings()
