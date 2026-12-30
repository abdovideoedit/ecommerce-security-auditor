"""Authorization lifecycle: effective status, scope resolution, revocation."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.errors import ExpiredAuthorization, NotFound, UnauthorizedTarget
from app.models.entities import Authorization, AuthorizedDomain
from app.models.enums import AuthorizationStatus
from app.security.scope import ScopeEntry


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def effective_status(authorization: Authorization, now: datetime | None = None) -> AuthorizationStatus:
    if authorization.status == AuthorizationStatus.revoked:
        return AuthorizationStatus.revoked
    now = now or utcnow()
    if _aware(authorization.expires_at) <= now:
        return AuthorizationStatus.expired
    return AuthorizationStatus.active


@dataclass
class ProjectScope:
    project_id: str
    entries: list[ScopeEntry]
    authorization_ids: list[str]
    earliest_expiry: datetime | None
    has_expired_only: bool

    @property
    def is_empty(self) -> bool:
        return not self.entries


def load_authorization(db: Session, project_id: str, authorization_id: str) -> Authorization:
    authorization = db.get(Authorization, authorization_id)
    if authorization is None or authorization.project_id != project_id:
        raise NotFound("authorization not found")
    return authorization


def resolve_project_scope(db: Session, project_id: str) -> ProjectScope:
    """Collect every allowlist entry from every non-revoked, unexpired authorization."""
    now = utcnow()
    rows = db.execute(
        select(Authorization)
        .where(Authorization.project_id == project_id)
        .options(selectinload(Authorization.domains))
    ).scalars().all()

    entries: list[ScopeEntry] = []
    active_ids: list[str] = []
    expiries: list[datetime] = []
    expired_present = False

    for row in rows:
        status = effective_status(row, now)
        if status is AuthorizationStatus.revoked:
            continue
        if status is AuthorizationStatus.expired:
            expired_present = True
            continue
        active_ids.append(row.id)
        expiries.append(_aware(row.expires_at))
        for domain in row.domains:
            entries.append(
                ScopeEntry(hostname=domain.hostname, include_subdomains=domain.include_subdomains, port=domain.port)
            )

    return ProjectScope(
        project_id=project_id,
        entries=entries,
        authorization_ids=active_ids,
        earliest_expiry=min(expiries) if expiries else None,
        has_expired_only=expired_present and not active_ids,
    )


def require_scope(db: Session, project_id: str) -> ProjectScope:
    """Fail closed: no active authorization means nothing in this project may be touched."""
    scope = resolve_project_scope(db, project_id)
    if scope.is_empty:
        if scope.has_expired_only:
            raise ExpiredAuthorization({"project_id": project_id, "reason": "every authorization has expired"})
        raise UnauthorizedTarget({"project_id": project_id, "reason": "no active authorization registered"})
    return scope


def domains_for(db: Session, authorization_id: str) -> list[AuthorizedDomain]:
    return list(
        db.execute(select(AuthorizedDomain).where(AuthorizedDomain.authorization_id == authorization_id)).scalars()
    )
