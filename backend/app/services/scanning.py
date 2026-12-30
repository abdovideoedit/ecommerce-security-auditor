"""Scan job lifecycle: create, run, normalise, dedupe, cancel.

The job row is the single source of truth. A worker claims a queued row, runs it, and
writes back status, stats and findings. Nothing here invents an alert.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import AppError, Conflict, NotFound
from app.models.entities import Evidence, Finding, ScanJob, ScanResult, User
from app.models.enums import ScanProfile, ScanStatus, Severity, VerificationStatus
from app.scanners.base import RawAlert, ScannerAdapter, ScannerError, ScannerUnavailable
from app.scanners.http_probe import ProbeError, analyse as analyse_snapshot, guarded_fetch
from app.scanners.normalize import fingerprint, to_finding_fields
from app.services.scope_service import enforce_url

POLL_INTERVAL_SECONDS = 2.0
POLL_TIMEOUT_SECONDS = 240.0


class ActiveScanNotAuthorized(AppError):
    status_code = 403
    code = "invalid_scope"

    def __init__(self) -> None:
        super().__init__(
            self.code,
            "Active scanning needs its own authorization, scope review and explicit approval; it is not implemented in 0.2",
            {"profile": "active", "allowed_profiles": ["passive"]},
        )


def create_job(
    db: Session,
    *,
    user: User,
    project_id: str,
    target_url: str,
    profile: ScanProfile,
    scanner: str = "http-probe",
) -> ScanJob:
    if profile is not ScanProfile.passive:
        raise ActiveScanNotAuthorized()
    decision = enforce_url(db, project_id, target_url)
    job = ScanJob(
        project_id=project_id,
        authorization_id=decision.authorization_id or "",
        target_url=decision.url,
        target_hostname=decision.hostname or "",
        profile=profile,
        status=ScanStatus.queued,
        scanner=scanner,
        created_by=user.id,
        stats={"resolved_ips": list(decision.resolved_ips)},
    )
    db.add(job)
    db.flush()
    return job


def get_job(db: Session, project_id: str, job_id: str) -> ScanJob:
    job = db.get(ScanJob, job_id)
    if job is None or job.project_id != project_id:
        raise NotFound("scan not found")
    return job


def claim_next(db: Session) -> ScanJob | None:
    """Claim one queued job. SKIP LOCKED keeps two workers off the same row on Postgres."""
    stmt = (
        select(ScanJob)
        .where(ScanJob.status == ScanStatus.queued)
        .order_by(ScanJob.created_at)
        .limit(1)
    )
    try:
        stmt = stmt.with_for_update(skip_locked=True)
    except Exception:  # noqa: BLE001 - SQLite has no SKIP LOCKED
        pass
    job = db.execute(stmt).scalar_one_or_none()
    if job is None:
        return None
    job.status = ScanStatus.running
    job.started_at = datetime.now(timezone.utc)
    db.commit()
    return job


def _upsert_findings(db: Session, job: ScanJob, alerts: list[RawAlert]) -> tuple[int, int]:
    created = duplicates = 0
    for alert in alerts:
        fields = to_finding_fields(alert)
        existing = db.execute(
            select(Finding).where(
                Finding.project_id == job.project_id, Finding.fingerprint == fields["fingerprint"]
            )
        ).scalar_one_or_none()
        if existing is not None:
            duplicates += 1
            existing.scan_job_id = job.id
            continue
        finding = Finding(
            project_id=job.project_id,
            scan_job_id=job.id,
            fingerprint=fields["fingerprint"],
            title=fields["title"],
            description=fields["description"],
            asset=fields["asset"],
            severity=fields["severity"],
            confidence=fields["confidence"],
            owasp_category=fields["owasp_category"],
            business_impact=fields["business_impact"],
            remediation=fields["remediation"],
            verification_status=VerificationStatus.unverified,
        )
        db.add(finding)
        db.flush()
        db.add(
            Evidence(
                finding_id=finding.id,
                kind="scanner_alert",
                redacted_content=fields["evidence_text"],
                sha256=fingerprint(alert),
            )
        )
        created += 1
    return created, duplicates


def _run_probe(db: Session, job: ScanJob) -> ScanJob:
    """The built-in passive HTTP assessment. No scanner service required."""
    from app.services.scope_service import guard_for_project

    try:
        guard, _, _ = guard_for_project(db, job.project_id)
        snapshot = guarded_fetch(job.target_url, guard)
        alerts = analyse_snapshot(snapshot)
        db.add(
            ScanResult(
                scan_job_id=job.id,
                scanner="http-probe",
                raw={"status": snapshot.status, "redirects": snapshot.history, "alerts": len(alerts)},
            )
        )
        created, duplicates = _upsert_findings(db, job, alerts)
        job.status = ScanStatus.completed
        job.scanner_version = "0.4.0"
        job.finished_at = datetime.now(timezone.utc)
        job.stats = {
            **job.stats,
            "alerts_received": len(alerts),
            "findings_created": created,
            "duplicates_skipped": duplicates,
            "http_status": snapshot.status,
            "redirects_followed": len(snapshot.history),
            "severity_counts": _severity_counts(db, job),
        }
        db.commit()
        return job
    except ProbeError as exc:
        job.status = ScanStatus.failed
        job.error_code = "scanner_failure"
        job.error_message = str(exc)[:2000]
        job.finished_at = datetime.now(timezone.utc)
        db.commit()
        return job
    except Exception as exc:  # noqa: BLE001 - a refused redirect or a crash lands on the row
        db.rollback()
        job = db.get(ScanJob, job.id)
        if job is not None:
            job.status = ScanStatus.failed
            job.error_code = "invalid_scope" if type(exc).__name__ in {"InvalidScope", "ForbiddenNetwork"} else "worker_error"
            job.error_message = f"{type(exc).__name__}: {exc}"[:2000]
            job.finished_at = datetime.now(timezone.utc)
            db.commit()
        return job


def run_job(db: Session, job: ScanJob, adapter: ScannerAdapter | None = None) -> ScanJob:
    """Execute one claimed job. Every failure mode is written to the row, never swallowed."""
    if job.scanner == "http-probe":
        return _run_probe(db, job)
    try:
        if adapter is None:
            raise ScannerUnavailable("not_configured")
        version = adapter.version()
        job.scanner_version = version
        scan_id = adapter.start_passive_scan(job.target_url)

        deadline = time.monotonic() + POLL_TIMEOUT_SECONDS
        progress = 0
        while time.monotonic() < deadline:
            db.refresh(job)
            if job.status == ScanStatus.canceled:
                adapter.stop(scan_id)
                job.finished_at = datetime.now(timezone.utc)
                db.commit()
                return job
            progress = adapter.scan_status(scan_id)
            if progress >= 100:
                break
            time.sleep(POLL_INTERVAL_SECONDS)

        alerts = adapter.fetch_alerts(job.target_url)
        db.add(ScanResult(scan_job_id=job.id, scanner=adapter.name, raw={"alerts": len(alerts), "progress": progress}))
        created, duplicates = _upsert_findings(db, job, alerts)

        job.status = ScanStatus.completed
        job.finished_at = datetime.now(timezone.utc)
        job.stats = {
            **job.stats,
            "alerts_received": len(alerts),
            "findings_created": created,
            "duplicates_skipped": duplicates,
            "severity_counts": _severity_counts(db, job),
        }
        db.commit()
        return job
    except ScannerUnavailable as exc:
        job.status = ScanStatus.failed
        job.error_code = "scanner_unavailable"
        job.error_message = f"{exc.reason}: {exc.detail}"
        job.finished_at = datetime.now(timezone.utc)
        db.commit()
        return job
    except ScannerError as exc:
        job.status = ScanStatus.failed
        job.error_code = "scanner_failure"
        job.error_message = str(exc)
        job.finished_at = datetime.now(timezone.utc)
        db.commit()
        return job
    except Exception as exc:  # noqa: BLE001 - a crash must land on the row
        db.rollback()
        job = db.get(ScanJob, job.id)
        if job is not None:
            job.status = ScanStatus.failed
            job.error_code = "worker_error"
            job.error_message = f"{type(exc).__name__}: {exc}"[:2000]
            job.finished_at = datetime.now(timezone.utc)
            db.commit()
        raise


def _severity_counts(db: Session, job: ScanJob) -> dict:
    counts = {severity.value: 0 for severity in Severity}
    for finding in db.execute(select(Finding).where(Finding.scan_job_id == job.id)).scalars():
        counts[finding.severity.value] += 1
    return counts


def cancel(db: Session, job: ScanJob) -> ScanJob:
    if job.status in (ScanStatus.completed, ScanStatus.failed):
        raise Conflict("scan already finished")
    job.status = ScanStatus.canceled
    job.finished_at = datetime.now(timezone.utc)
    db.commit()
    return job
