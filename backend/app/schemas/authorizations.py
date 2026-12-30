from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field, field_validator

from app.models.enums import AuthorizationStatus, EvidenceType
from app.schemas.common import ORMModel
from app.security.scope import HOSTNAME_RE


class DomainIn(BaseModel):
    hostname: str = Field(min_length=3, max_length=253)
    include_subdomains: bool = False
    port: int | None = Field(default=None, ge=1, le=65535)

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, value: str) -> str:
        host = value.strip().lower().rstrip(".")
        if "*" in host:
            raise ValueError("wildcards are not allowed; list each hostname and set include_subdomains explicitly")
        if not HOSTNAME_RE.match(host):
            raise ValueError("not a valid hostname")
        return host


class AuthorizationCreate(BaseModel):
    evidence_type: EvidenceType
    evidence_ref: str = Field(min_length=3, max_length=500, description="Where the evidence lives: contract id, ticket, email subject")
    evidence_text: str = Field(default="", max_length=20000)
    granted_by: str = Field(min_length=2, max_length=200)
    expires_at: datetime
    notes: str = Field(default="", max_length=5000)
    domains: list[DomainIn] = Field(min_length=1)


class DomainOut(ORMModel):
    id: str
    hostname: str
    include_subdomains: bool
    port: int | None


class AuthorizationOut(ORMModel):
    id: str
    project_id: str
    evidence_type: EvidenceType
    evidence_ref: str
    evidence_sha256: str | None
    evidence_path: str | None
    granted_by: str
    granted_at: datetime
    expires_at: datetime
    status: AuthorizationStatus
    revoked_at: datetime | None
    notes: str
    created_at: datetime
    domains: list[DomainOut] = []


class RevokeRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)


class ScopeCheckRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2000)


class ScopeCheckResponse(BaseModel):
    allowed: bool
    url: str
    hostname: str | None = None
    matched_scope: str | None = None
    authorization_id: str | None = None
    authorization_expires_at: datetime | None = None
    resolved_ips: list[str] = []
    reason: str | None = None
    checked_at: datetime
