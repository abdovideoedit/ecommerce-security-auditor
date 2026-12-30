from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from app.models.enums import ScanProfile, ScanStatus, Severity, VerificationStatus
from app.schemas.common import ORMModel


class ScanCreate(BaseModel):
    target_url: str = Field(min_length=8, max_length=2000)
    profile: ScanProfile = ScanProfile.passive
    scanner: str = Field(default="http-probe", pattern="^(http-probe|owasp-zap)$")


class ScanOut(ORMModel):
    id: str
    project_id: str
    authorization_id: str
    target_url: str
    target_hostname: str
    profile: ScanProfile
    status: ScanStatus
    scanner: str
    scanner_version: str | None
    started_at: datetime | None
    finished_at: datetime | None
    error_code: str | None
    error_message: str | None
    stats: dict
    created_at: datetime


class FindingOut(ORMModel):
    id: str
    project_id: str
    scan_job_id: str
    title: str
    description: str
    asset: str
    severity: Severity
    cvss_score: float | None
    confidence: int
    owasp_category: str
    business_impact: str
    remediation: str
    verification_status: VerificationStatus
    discovered_at: datetime
