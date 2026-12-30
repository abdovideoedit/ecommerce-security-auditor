"""Append-only audit trail. Every state change and every refused action is recorded."""
from __future__ import annotations

from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.models.entities import AuditLog, User


def record_audit(
    db: Session,
    *,
    organization_id: str,
    action: str,
    actor: User | None = None,
    target_type: str = "",
    target_id: str = "",
    outcome: str = "success",
    request: Request | None = None,
    detail: dict[str, Any] | None = None,
) -> AuditLog:
    entry = AuditLog(
        organization_id=organization_id,
        actor_id=actor.id if actor else None,
        actor_email=actor.email if actor else "",
        action=action,
        target_type=target_type,
        target_id=target_id,
        outcome=outcome,
        ip_address=(request.client.host if request and request.client else None),
        user_agent=(request.headers.get("user-agent") if request else None),
        detail=detail or {},
    )
    db.add(entry)
    db.flush()
    return entry
