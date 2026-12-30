from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel


class AnalysisRequest(BaseModel):
    language: str = Field(default="ar", pattern="^(ar|en)$")
    scan_job_id: str | None = None


class FindingAnalysisOut(ORMModel):
    id: str
    finding_id: str
    explanation: str
    business_impact: str
    remediation: str
    priority: str
    false_positive_likelihood: str
    evidence_sha256: str


class AnalysisRunOut(ORMModel):
    id: str
    project_id: str
    scan_job_id: str | None
    source: str
    provider: str
    model_name: str
    language: str
    findings_analyzed: int
    summary: str
    executive_summary: str
    note: str
    created_at: datetime
    items: list[FindingAnalysisOut] = []
