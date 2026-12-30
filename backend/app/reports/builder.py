"""Assemble a report document from what the platform actually stored.

Nothing here reaches back to the target. A report is a view of rows: project, authorization
scope, scan, findings with their evidence, analysis if one was run, and the comparison with
the previous scan.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import __version__
from app.models.entities import AnalysisRun, Authorization, Evidence, Finding, Project, ScanJob
from app.services.authorizations import effective_status


def _finding_row(db: Session, finding: Finding) -> dict:
    evidence = db.execute(select(Evidence).where(Evidence.finding_id == finding.id)).scalars().first()
    return {
        "id": finding.id,
        "title": finding.title,
        "severity": finding.severity.value,
        "confidence": finding.confidence,
        "owasp_category": finding.owasp_category,
        "asset": finding.asset,
        "description": finding.description,
        "business_impact": finding.business_impact,
        "remediation": finding.remediation,
        "verification_status": finding.verification_status.value,
        "discovered_at": finding.discovered_at.isoformat(),
        "evidence": evidence.redacted_content if evidence else "",
        "evidence_sha256": evidence.sha256 if evidence else "",
    }


def _authorization_rows(db: Session, project_id: str) -> list[dict]:
    rows = db.execute(
        select(Authorization).where(Authorization.project_id == project_id).order_by(Authorization.created_at.desc())
    ).scalars().all()
    out = []
    for row in rows:
        out.append(
            {
                "id": row.id,
                "status": effective_status(row).value,
                "evidence_type": row.evidence_type.value,
                "evidence_ref": row.evidence_ref,
                "evidence_sha256": row.evidence_sha256 or "",
                "granted_by": row.granted_by,
                "granted_at": row.granted_at.isoformat(),
                "expires_at": row.expires_at.isoformat(),
                "hostnames": sorted({d.hostname for d in row.domains}),
            }
        )
    return out


def compare_scans(db: Session, project_id: str, current_scan_id: str | None) -> dict:
    """New, still open, and no longer reported, by fingerprint against the previous scan."""
    scans = db.execute(
        select(ScanJob)
        .where(ScanJob.project_id == project_id, ScanJob.status == "completed")
        .order_by(ScanJob.finished_at.desc())
        .limit(2)
    ).scalars().all()
    if len(scans) < 2:
        return {"available": False, "reason": "needs two completed scans to compare"}

    current, previous = scans[0], scans[1]
    current_ids = {
        f.fingerprint
        for f in db.execute(select(Finding).where(Finding.scan_job_id == current.id)).scalars()
    }
    previous_ids = {
        f.fingerprint
        for f in db.execute(select(Finding).where(Finding.scan_job_id == previous.id)).scalars()
    }
    return {
        "available": True,
        "current_scan_id": current.id,
        "previous_scan_id": previous.id,
        "new": sorted(current_ids - previous_ids),
        "resolved": sorted(previous_ids - current_ids),
        "still_open": sorted(current_ids & previous_ids),
    }


def build_report(db: Session, project: Project, scan: ScanJob | None, language: str = "ar") -> dict:
    findings = []
    if scan is not None:
        findings = list(
            db.execute(
                select(Finding).where(Finding.scan_job_id == scan.id).order_by(Finding.severity, Finding.title)
            ).scalars()
        )
    analysis = db.execute(
        select(AnalysisRun).where(AnalysisRun.project_id == project.id).order_by(AnalysisRun.created_at.desc()).limit(1)
    ).scalar_one_or_none()

    severity_counts: dict[str, int] = {}
    for finding in findings:
        severity_counts[finding.severity.value] = severity_counts.get(finding.severity.value, 0) + 1

    return {
        "meta": {
            "platform": "E-Commerce Security Auditor",
            "version": __version__,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "language": "ar" if language == "ar" else "en",
        },
        "project": {"id": project.id, "name": project.name, "description": project.description},
        "authorizations": _authorization_rows(db, project.id),
        "scan": None
        if scan is None
        else {
            "id": scan.id,
            "scanner": scan.scanner,
            "scanner_version": scan.scanner_version,
            "profile": scan.profile.value,
            "status": scan.status.value,
            "target": scan.target_url,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            "error_code": scan.error_code,
            "stats": scan.stats,
        },
        "summary": {
            "findings": len(findings),
            "by_severity": severity_counts,
        },
        "findings": [_finding_row(db, f) for f in findings],
        "analysis": None
        if analysis is None
        else {
            "source": analysis.source,
            "model": analysis.model_name,
            "executive_summary": analysis.executive_summary,
            "summary": analysis.summary,
        },
        "comparison": compare_scans(db, project.id, scan.id if scan else None),
        "limitations": [
            "Passive assessment only: one GET per authorised URL, no forms, no logins, no orders.",
            "Findings are observations, not proof of exploitability. Verify before acting.",
            "Modules B to F are not implemented; see /api/v1/capabilities for the list.",
        ],
    }
