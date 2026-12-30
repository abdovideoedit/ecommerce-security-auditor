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
    zap_configured = bool(settings.zap_api_url)
    return {
        "version": __version__,
        "scanner": {
            "backend": "owasp-zap",
            "configured": zap_configured,
            "state": "available" if zap_configured else "unavailable",
            "note": (
                "ZAP API URL is configured"
                if zap_configured
                else "No ZAP API URL configured. Scans cannot run on this instance; the adapter reports this instead of scanning."
            ),
        },
        "release": "0.1.0",
        "planned": ["scanner adapter execution", "ai analysis", "e-commerce test modules", "reports"],
        "allow_private_targets": settings.allow_private_targets,
    }
