"""Health and capability reporting. Never claims a capability that is not configured."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app import __version__
from app.core.config import get_settings
from app.core.db import get_db

router = APIRouter(tags=["system"])


@router.get("/health")
def health(db: Session = Depends(get_db)):
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001 - health must answer, not raise
        db_ok = False
    settings = get_settings()
    return {
        "status": "ok" if db_ok else "degraded",
        "version": __version__,
        "database": "up" if db_ok else "down",
        "time": datetime.now(timezone.utc).isoformat(),
        "environment": settings.environment,
    }


@router.get("/capabilities")
def capabilities():
    settings = get_settings()
    from app.ai.provider import provider_capability
    from app.scanners.modules import module_capability
    from app.scanners.registry import scanner_capability

    return {
        "version": __version__,
        "scanner": scanner_capability(),
        "modules": module_capability(),
        "ai": provider_capability(),
        "release": "0.4.0",
        "planned": ["authentication, authorisation, cart, order and payment modules", "reports"],
        "allow_private_targets": settings.allow_private_targets,
        "worker": "in-process" if settings.worker_enabled else "disabled",
    }
