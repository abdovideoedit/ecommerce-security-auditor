from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.core.db import get_db
from app.models.entities import AuditLog, User
from app.models.enums import Role
from app.schemas.audit import AuditOut
from app.schemas.common import Page

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=Page[AuditOut])
def index(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    action: str | None = Query(default=None, max_length=80),
    user: User = Depends(require_roles(Role.owner, Role.admin, Role.analyst, Role.viewer)),
    db: Session = Depends(get_db),
):
    base = select(AuditLog).where(AuditLog.organization_id == user.organization_id)
    if action:
        base = base.where(AuditLog.action == action)
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = db.execute(base.order_by(AuditLog.created_at.desc()).limit(limit).offset(offset)).scalars().all()
    return Page[AuditOut](
        items=[AuditOut.model_validate(r) for r in rows], total=int(total), limit=limit, offset=offset
    )
