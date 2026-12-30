"""Scope preflight: answers "may we touch this URL?" without touching it."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.db import get_db
from app.models.entities import User
from app.schemas.authorizations import ScopeCheckRequest, ScopeCheckResponse
from app.security.audit import record_audit
from app.services.projects import get_project
from app.services.scope_service import check_url

router = APIRouter(prefix="/projects/{project_id}/scope", tags=["scope"])


@router.post("/check", response_model=ScopeCheckResponse)
def check(
    project_id: str,
    payload: ScopeCheckRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    get_project(db, user.organization_id, project_id)
    result = check_url(db, project_id, payload.url)
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="scope.check",
        target_type="project",
        target_id=project_id,
        outcome="success" if result.allowed else "denied",
        request=request,
        detail={"url": payload.url, "reason": result.reason, "hostname": result.hostname},
    )
    db.commit()
    return result
