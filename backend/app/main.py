import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import settings
from app.database import SessionLocal, init_db
from app.routers import (
    alerts_reports,
    cloud_network,
    decoys,
    honeypots,
    intelligence,
    overview,
    tokens_files,
)
from app.seed import seed_initial_data
from app.services.alert_hub import ws_manager
from app.services.honeyfile_watcher import honeyfile_watcher
from app.services.honeypot_runtime import live_honeypot_manager


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()

    ws_manager.set_loop(asyncio.get_running_loop())
    honeyfile_watcher.start()
    await live_honeypot_manager.start()
    try:
        yield
    finally:
        await live_honeypot_manager.stop()
        honeyfile_watcher.stop()


app = FastAPI(
    title=settings.APP_NAME,
    description="An Intelligent Cloud-Based Cyber Threat Detection and Analysis System (12 Modules)",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list + ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(overview.router)
app.include_router(honeypots.router)
app.include_router(tokens_files.router)
app.include_router(decoys.router)
app.include_router(cloud_network.router)
app.include_router(intelligence.router)
app.include_router(alerts_reports.router)


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "service": settings.APP_NAME,
        "environment": settings.ENVIRONMENT,
        "live_listeners": live_honeypot_manager.status(),
    }


# Serve bundled React Web UI directly from the same software
_frontend_dir = Path(settings.FRONTEND_DIST_DIR)
_assets_dir = _frontend_dir / "assets"
if _assets_dir.exists():
    app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="frontend-assets")


@app.get("/{full_path:path}")
def serve_spa(full_path: str):
    if full_path.startswith(("api/", "ws/", "decoy-portal/")):
        raise HTTPException(status_code=404, detail="Endpoint not found")
    index_file = _frontend_dir / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return {
        "service": settings.APP_NAME,
        "message": "Frontend static bundle not found. Build frontend or open /docs.",
    }
