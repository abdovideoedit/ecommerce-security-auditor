"""Report generation and download."""
from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.core.config import get_settings
from app.core.db import get_db
from app.core.errors import AppError, NotFound
from app.models.entities import Project, Report, ScanJob, User
from app.models.enums import ReportFormat, Role
from app.reports.builder import build_report
from app.reports.render import render_html, render_json, render_pdf
from app.schemas.reports import ReportOut, ReportRequest
from app.security.audit import record_audit
from app.services.projects import get_project

router = APIRouter(prefix="/projects/{project_id}/reports", tags=["reports"])

RENDERERS = {ReportFormat.json: render_json, ReportFormat.html: render_html, ReportFormat.pdf: render_pdf}
SUFFIX = {ReportFormat.json: "json", ReportFormat.html: "html", ReportFormat.pdf: "pdf"}
MEDIA = {
    ReportFormat.json: "application/json",
    ReportFormat.html: "text/html; charset=utf-8",
    ReportFormat.pdf: "application/pdf",
}


class ReportGenerationFailed(AppError):
    status_code = 500
    code = "report_generation_failure"

    def __init__(self, message: str | None = None):
        super().__init__(self.code, message)


def _render(report: dict, fmt: ReportFormat) -> bytes:
    try:
        return RENDERERS[fmt](report)
    except Exception as exc:  # noqa: BLE001 - the caller records a failure, never a fake file
        raise ReportGenerationFailed(f"{type(exc).__name__}: {exc}"[:500]) from exc


@router.post("", response_model=ReportOut, status_code=201)
def generate(
    project_id: str,
    payload: ReportRequest,
    request: Request,
    user: User = Depends(require_roles(Role.owner, Role.admin, Role.analyst)),
    db: Session = Depends(get_db),
):
    project = get_project(db, user.organization_id, project_id)
    scan = None
    if payload.scan_job_id:
        scan = db.get(ScanJob, payload.scan_job_id)
        if scan is None or scan.project_id != project_id:
            raise NotFound("scan not found")
    else:
        scan = db.execute(
            select(ScanJob).where(ScanJob.project_id == project_id).order_by(ScanJob.created_at.desc()).limit(1)
        ).scalar_one_or_none()

    document = build_report(db, project, scan, language=payload.language)
    data = _render(document, payload.format)

    digest = hashlib.sha256(data).hexdigest()
    directory = Path(get_settings().data_dir) / "reports" / project_id
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{digest[:16]}.{SUFFIX[payload.format]}"
    path.write_bytes(data)

    report = Report(
        project_id=project_id,
        scan_job_id=scan.id if scan else None,
        format=payload.format,
        path=str(path),
        sha256=digest,
        generated_by=user.id,
    )
    db.add(report)
    db.flush()
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="report.generate",
        target_type="report",
        target_id=report.id,
        request=request,
        detail={"format": payload.format.value, "bytes": len(data), "scan_id": report.scan_job_id},
    )
    db.commit()
    db.refresh(report)
    return ReportOut.model_validate(report)


@router.get("", response_model=list[ReportOut])
def index(project_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    get_project(db, user.organization_id, project_id)
    rows = db.execute(
        select(Report).where(Report.project_id == project_id).order_by(Report.created_at.desc()).limit(50)
    ).scalars().all()
    return [ReportOut.model_validate(r) for r in rows]


@router.get("/{report_id}/download")
def download(
    project_id: str,
    report_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    get_project(db, user.organization_id, project_id)
    report = db.get(Report, report_id)
    if report is None or report.project_id != project_id:
        raise NotFound("report not found")
    path = Path(report.path)
    if not path.exists():
        raise NotFound("report file is no longer on disk")
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="report.download",
        target_type="report",
        target_id=report.id,
        request=request,
    )
    db.commit()
    return FileResponse(
        path,
        media_type=MEDIA[report.format],
        filename=f"{project_id[:8]}-{report.id[:8]}.{SUFFIX[report.format]}",
    )
