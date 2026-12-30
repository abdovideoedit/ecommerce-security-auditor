"""Adapter selection. The only place that decides which scanner backend exists."""
from __future__ import annotations

from app.core.config import get_settings
from app.scanners.base import ScannerUnavailable
from app.scanners.zap import ZapAdapter


def get_adapter() -> ZapAdapter:
    settings = get_settings()
    if not settings.zap_api_url:
        raise ScannerUnavailable(
            "not_configured",
            {"hint": "No ZAP API URL on this instance. Scans cannot run here."},
        )
    return ZapAdapter(settings.zap_api_url, settings.zap_api_key)


def scanner_capability() -> dict:
    settings = get_settings()
    configured = bool(settings.zap_api_url)
    return {
        "backend": "owasp-zap",
        "configured": configured,
        "state": "available" if configured else "unavailable",
        "active_scanning": False,
        "note": (
            "ZAP API configured; passive assessments only."
            if configured
            else "No ZAP API URL configured. Scans cannot run on this instance."
        ),
    }
