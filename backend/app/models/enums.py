from __future__ import annotations

import enum


class Role(str, enum.Enum):
    owner = "owner"
    admin = "admin"
    analyst = "analyst"
    viewer = "viewer"


class ProjectStatus(str, enum.Enum):
    active = "active"
    archived = "archived"


class AuthorizationStatus(str, enum.Enum):
    active = "active"
    expired = "expired"
    revoked = "revoked"


class EvidenceType(str, enum.Enum):
    document = "document"
    email = "email"
    contract = "contract"
    bug_bounty_scope = "bug_bounty_scope"
    lab_ownership = "lab_ownership"


class ScanProfile(str, enum.Enum):
    passive = "passive"
    active = "active"


class ScanStatus(str, enum.Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"
    canceled = "canceled"


class Severity(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    informational = "informational"


class VerificationStatus(str, enum.Enum):
    unverified = "unverified"
    verified = "verified"
    false_positive = "false_positive"
    fixed = "fixed"


class RemediationStatus(str, enum.Enum):
    open = "open"
    in_progress = "in_progress"
    fixed = "fixed"
    accepted_risk = "accepted_risk"


class ReportFormat(str, enum.Enum):
    pdf = "pdf"
    json = "json"
    html = "html"
