"""Project queries, always tenant-scoped."""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import NotFound
from app.models.entities import Project, ScanJob, User


def list_projects(db: Session, organization_id: str, limit: int, offset: int) -> tuple[list[Project], int]:
    base = select(Project).where(Project.organization_id == organization_id)
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = db.execute(base.order_by(Project.created_at.desc()).limit(limit).offset(offset)).scalars().all()
    return list(rows), int(total)


def get_project(db: Session, organization_id: str, project_id: str) -> Project:
    project = db.get(Project, project_id)
    if project is None or project.organization_id != organization_id:
        raise NotFound("project not found")
    return project


def scan_count(db: Session, project_id: str) -> int:
    return int(
        db.execute(select(func.count()).select_from(ScanJob).where(ScanJob.project_id == project_id)).scalar_one()
    )


def ensure_owner(user: User) -> None:
    from app.core.errors import Forbidden
    from app.models.enums import Role

    if user.role not in (Role.owner, Role.admin):
        raise Forbidden("only owner or admin may change project configuration")
