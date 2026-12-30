from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from app.models.enums import ReportFormat
from app.schemas.common import ORMModel


class ReportRequest(BaseModel):
    format: ReportFormat
    language: str = Field(default="ar", pattern="^(ar|en)$")
    scan_job_id: str | None = None


class ReportOut(ORMModel):
    id: str
    project_id: str
    scan_job_id: str | None
    format: ReportFormat
    sha256: str
    created_at: datetime
