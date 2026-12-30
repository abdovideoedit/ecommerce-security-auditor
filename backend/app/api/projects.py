"""Project CRUD. Every read and write is scoped to the caller's organization."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.core.db import get_db
from app.core.errors import Conflict
from app.models.entities import Project, User
from app.models.enums import Role
from app.schemas.common import Page
from app.schemas.projects import (
    AuthorizationSummary,
    ProjectCreate,
    ProjectDetail,
    ProjectOut,
    ProjectUpdate,
)
from app.security.audit import record_audit
from app.services.authorizations import effective_status, resolve_project_scope
from app.services.projects import get_project, list_projects, scan_count

router = APIRouter(prefix="/projects", tags=["projects"])


def _detail(db: Session, project: Project) -> ProjectDetail:
    scope = resolve_project_scope(db, project.id)
    summaries = []
    for authorization in project.authorizations:
        summaries.append(
            AuthorizationSummary(
                id=authorization.id,
                status=effective_status(authorization).value,
                expires_at=authorization.expires_at,
                hostnames=[d.hostname for d in authorization.domains],
            )
        )
    return ProjectDetail(
        **ProjectOut.model_validate(project).model_dump(),
        authorizations=summaries,
        authorized_hostnames=sorted({entry.hostname for entry in scope.entries}),
        scan_count=scan_count(db, project.id),
    )


@router.get("", response_model=Page[ProjectDetail])
def index(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """The list carries the same shape as the detail, so a row can show its scope."""
    items, total = list_projects(db, user.organization_id, limit, offset)
    return Page[ProjectDetail](
        items=[_detail(db, project) for project in items], total=total, limit=limit, offset=offset
    )


@router.post("", response_model=ProjectDetail, status_code=201)
def create(
    payload: ProjectCreate,
    request: Request,
    user: User = Depends(require_roles(Role.owner, Role.admin, Role.analyst)),
    db: Session = Depends(get_db),
):
    clash = (
        db.query(Project)
        .filter(Project.organization_id == user.organization_id, Project.name == payload.name)
        .first()
    )
    if clash is not None:
        raise Conflict("a project with this name already exists")
    project = Project(
        organization_id=user.organization_id,
        name=payload.name,
        description=payload.description,
        created_by=user.id,
    )
    db.add(project)
    db.flush()
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="project.create",
        target_type="project",
        target_id=project.id,
        request=request,
        detail={"name": project.name},
    )
    db.commit()
    db.refresh(project)
    return _detail(db, project)


@router.get("/{project_id}", response_model=ProjectDetail)
def show(project_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _detail(db, get_project(db, user.organization_id, project_id))


@router.patch("/{project_id}", response_model=ProjectDetail)
def update(
    project_id: str,
    payload: ProjectUpdate,
    request: Request,
    user: User = Depends(require_roles(Role.owner, Role.admin)),
    db: Session = Depends(get_db),
):
    project = get_project(db, user.organization_id, project_id)
    changes = payload.model_dump(exclude_unset=True)
    for key, value in changes.items():
        setattr(project, key, value)
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="project.update",
        target_type="project",
        target_id=project.id,
        request=request,
        detail={"fields": sorted(changes)},
    )
    db.commit()
    db.refresh(project)
    return _detail(db, project)
