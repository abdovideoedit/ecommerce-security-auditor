"""Scan jobs and findings."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.core.db import get_db
from app.models.entities import Finding, ScanJob, User
from app.models.enums import Role, ScanProfile, Severity
from app.schemas.common import Page
from app.schemas.scans import FindingOut, ScanCreate, ScanOut
from app.security.audit import record_audit
from app.services.projects import get_project
from app.services.scanning import cancel, create_job, get_job

router = APIRouter(tags=["scans"])


@router.post("/projects/{project_id}/scans", response_model=ScanOut, status_code=202)
def start_scan(
    project_id: str,
    payload: ScanCreate,
    request: Request,
    user: User = Depends(require_roles(Role.owner, Role.admin, Role.analyst)),
    db: Session = Depends(get_db),
):
    get_project(db, user.organization_id, project_id)
    job = create_job(
        db,
        user=user,
        project_id=project_id,
        target_url=payload.target_url,
        profile=payload.profile,
        scanner=payload.scanner,
    )
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="scan.create",
        target_type="scan_job",
        target_id=job.id,
        request=request,
        detail={"target": job.target_url, "profile": job.profile.value},
    )
    db.commit()
    db.refresh(job)
    return ScanOut.model_validate(job)


@router.get("/projects/{project_id}/scans", response_model=Page[ScanOut])
def list_scans(
    project_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    get_project(db, user.organization_id, project_id)
    base = select(ScanJob).where(ScanJob.project_id == project_id)
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = db.execute(base.order_by(ScanJob.created_at.desc()).limit(limit).offset(offset)).scalars().all()
    return Page[ScanOut](
        items=[ScanOut.model_validate(r) for r in rows], total=int(total), limit=limit, offset=offset
    )


@router.get("/projects/{project_id}/scans/{scan_id}", response_model=ScanOut)
def show_scan(
    project_id: str,
    scan_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    get_project(db, user.organization_id, project_id)
    return ScanOut.model_validate(get_job(db, project_id, scan_id))


@router.post("/projects/{project_id}/scans/{scan_id}/cancel", response_model=ScanOut)
def cancel_scan(
    project_id: str,
    scan_id: str,
    request: Request,
    user: User = Depends(require_roles(Role.owner, Role.admin, Role.analyst)),
    db: Session = Depends(get_db),
):
    get_project(db, user.organization_id, project_id)
    job = cancel(db, get_job(db, project_id, scan_id))
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="scan.cancel",
        target_type="scan_job",
        target_id=job.id,
        request=request,
    )
    return ScanOut.model_validate(job)


@router.get("/projects/{project_id}/findings", response_model=Page[FindingOut])
def list_findings(
    project_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    severity: Severity | None = Query(default=None),
    min_confidence: int | None = Query(default=None, ge=0, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    get_project(db, user.organization_id, project_id)
    base = select(Finding).where(Finding.project_id == project_id)
    if severity is not None:
        base = base.where(Finding.severity == severity)
    if min_confidence is not None:
        base = base.where(Finding.confidence >= min_confidence)
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = db.execute(base.order_by(Finding.discovered_at.desc()).limit(limit).offset(offset)).scalars().all()
    return Page[FindingOut](
        items=[FindingOut.model_validate(r) for r in rows], total=int(total), limit=limit, offset=offset
    )
