"""Turn a stored project scope into a validated decision about one URL."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import AppError, ExpiredAuthorization, ForbiddenNetwork, InvalidScope, UnauthorizedTarget
from app.schemas.authorizations import ScopeCheckResponse
from app.security.scope import ScopeGuard
from app.services.authorizations import require_scope


def guard_for_project(db: Session, project_id: str) -> tuple[ScopeGuard, str | None, datetime | None]:
    scope = require_scope(db, project_id)
    settings = get_settings()
    guard = ScopeGuard(
        scope.entries,
        allow_private_targets=settings.allow_private_targets,
        dns_timeout=settings.dns_timeout_seconds,
        max_redirect_hops=settings.max_redirect_hops,
    )
    return guard, (scope.authorization_ids[0] if scope.authorization_ids else None), scope.earliest_expiry


def check_url(db: Session, project_id: str, url: str, *, resolve: bool = True) -> ScopeCheckResponse:
    now = datetime.now(timezone.utc)
    try:
        guard, authorization_id, expires_at = guard_for_project(db, project_id)
    except (UnauthorizedTarget, ExpiredAuthorization) as exc:
        return ScopeCheckResponse(
            allowed=False, url=url, reason=exc.code, checked_at=now
        )
    try:
        target = guard.validate(url, resolve=resolve)
    except (InvalidScope, ForbiddenNetwork) as exc:
        return ScopeCheckResponse(
            allowed=False, url=url, reason=exc.code, checked_at=now,
            matched_scope=None, resolved_ips=list(exc.detail.get("addresses", [])),
        )
    return ScopeCheckResponse(
        allowed=True,
        url=target.url,
        hostname=target.hostname,
        matched_scope=target.matched_scope,
        authorization_id=authorization_id,
        authorization_expires_at=expires_at,
        resolved_ips=list(target.resolved_ips),
        checked_at=now,
    )


def enforce_url(db: Session, project_id: str, url: str) -> ScopeCheckResponse:
    """Same checks, but raises the typed error instead of returning a decision."""
    result = check_url(db, project_id, url)
    if not result.allowed:
        code = result.reason or "invalid_scope"
        detail = {"project_id": project_id, "url": url, "reason": code}
        if code == "unauthorized_target":
            raise UnauthorizedTarget(detail)
        if code == "expired_authorization":
            raise ExpiredAuthorization(detail)
        if code == "forbidden_network":
            raise ForbiddenNetwork(detail)
        raise InvalidScope(detail)
    return result
