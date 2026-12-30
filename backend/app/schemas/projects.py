from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from app.models.enums import ProjectStatus
from app.schemas.common import ORMModel


class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    description: str = Field(default="", max_length=5000)


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    status: ProjectStatus | None = None


class ProjectOut(ORMModel):
    id: str
    name: str
    description: str
    status: ProjectStatus
    created_by: str | None
    created_at: datetime
    updated_at: datetime


class AuthorizationSummary(BaseModel):
    id: str
    status: str
    expires_at: datetime
    hostnames: list[str]


class ProjectDetail(ProjectOut):
    authorizations: list[AuthorizationSummary] = []
    authorized_hostnames: list[str] = []
    scan_count: int = 0
