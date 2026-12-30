"""AI analysis endpoints. Every response says whether a model wrote it or a template did."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.core.db import get_db
from app.models.entities import FindingAnalysis, User
from app.models.enums import Role
from app.schemas.analysis import AnalysisRequest, AnalysisRunOut, FindingAnalysisOut
from app.security.audit import record_audit
from app.services.analysis import analyse_project, latest_run
from app.services.projects import get_project

router = APIRouter(prefix="/projects/{project_id}", tags=["analysis"])


@router.post("/analysis", response_model=AnalysisRunOut, status_code=201)
def run_analysis(
    project_id: str,
    payload: AnalysisRequest,
    request: Request,
    user: User = Depends(require_roles(Role.owner, Role.admin, Role.analyst)),
    db: Session = Depends(get_db),
):
    get_project(db, user.organization_id, project_id)
    run = analyse_project(db, project_id=project_id, user=user, language=payload.language, scan_job_id=payload.scan_job_id)
    record_audit(
        db,
        organization_id=user.organization_id,
        actor=user,
        action="analysis.run",
        target_type="analysis_run",
        target_id=run.id,
        request=request,
        detail={"source": run.source, "findings": run.findings_analyzed, "language": run.language},
    )
    db.commit()
    return _run_out(db, run)


@router.get("/analysis", response_model=AnalysisRunOut)
def show_analysis(project_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    from app.core.errors import NotFound

    get_project(db, user.organization_id, project_id)
    run = latest_run(db, project_id)
    if run is None:
        raise NotFound("no analysis has been run for this project")
    return _run_out(db, run)


@router.get("/analysis/{run_id}", response_model=AnalysisRunOut)
def show_run(project_id: str, run_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    from app.core.errors import NotFound
    from app.models.entities import AnalysisRun

    get_project(db, user.organization_id, project_id)
    run = db.get(AnalysisRun, run_id)
    if run is None or run.project_id != project_id:
        raise NotFound("analysis run not found")
    return _run_out(db, run)


def _run_out(db: Session, run) -> AnalysisRunOut:
    items = list(
        db.execute(select(FindingAnalysis).where(FindingAnalysis.run_id == run.id)).scalars()
    )
    data = AnalysisRunOut.model_validate(run).model_dump()
    data["items"] = [FindingAnalysisOut.model_validate(i).model_dump() for i in items]
    return AnalysisRunOut(**data)
