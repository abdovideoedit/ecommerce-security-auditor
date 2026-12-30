from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from app.models.enums import ScanStatus


def _project(client, headers):
    return client.post("/api/v1/projects", headers=headers, json={"name": f"Scan {uuid.uuid4().hex[:6]}"}).json()["id"]


def _authorize(client, headers, project_id, hostname="shop.example.com"):
    return client.post(
        f"/api/v1/projects/{project_id}/authorizations",
        headers=headers,
        json={
            "evidence_type": "document",
            "evidence_ref": "scope-1",
            "granted_by": "client@example.com",
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(),
            "domains": [{"hostname": hostname}],
        },
    )


def test_scan_refused_without_authorization(client, auth_headers, public_dns):
    headers = auth_headers("scan-noauth")
    project_id = _project(client, headers)
    response = client.post(
        f"/api/v1/projects/{project_id}/scans",
        headers=headers,
        json={"target_url": "https://shop.example.com/"},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "unauthorized_target"


def test_scan_refused_for_unlisted_host(client, auth_headers, public_dns):
    headers = auth_headers("scan-unlisted")
    project_id = _project(client, headers)
    _authorize(client, headers, project_id)
    response = client.post(
        f"/api/v1/projects/{project_id}/scans",
        headers=headers,
        json={"target_url": "https://other.example.com/"},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "invalid_scope"


def test_active_profile_is_refused(client, auth_headers, public_dns):
    headers = auth_headers("scan-active")
    project_id = _project(client, headers)
    _authorize(client, headers, project_id)
    response = client.post(
        f"/api/v1/projects/{project_id}/scans",
        headers=headers,
        json={"target_url": "https://shop.example.com/", "profile": "active"},
    )
    assert response.status_code == 403
    assert "authorization" in response.json()["error"]["message"].lower()


def test_passive_scan_is_queued_with_scope_proof(client, auth_headers, public_dns):
    headers = auth_headers("scan-ok")
    project_id = _project(client, headers)
    authorization = _authorize(client, headers, project_id).json()
    response = client.post(
        f"/api/v1/projects/{project_id}/scans",
        headers=headers,
        json={"target_url": "https://shop.example.com/cart"},
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["status"] == ScanStatus.queued.value
    assert body["authorization_id"] == authorization["id"]
    assert body["stats"]["resolved_ips"] == ["93.184.216.34"]

    listing = client.get(f"/api/v1/projects/{project_id}/scans", headers=headers).json()
    assert listing["total"] == 1

    cancelled = client.post(f"/api/v1/projects/{project_id}/scans/{body['id']}/cancel", headers=headers)
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == ScanStatus.canceled.value


def test_worker_marks_job_failed_when_scanner_missing(client, auth_headers, public_dns):
    """No ZAP configured: the job must fail honestly, not complete with zero findings."""
    from app.core.db import SessionLocal
    from app.models.entities import ScanJob
    from app.services.scanning import claim_next
    from app.workers.queue import InProcessWorker

    headers = auth_headers("scan-worker")
    project_id = _project(client, headers)
    _authorize(client, headers, project_id)
    created = client.post(
        f"/api/v1/projects/{project_id}/scans",
        headers=headers,
        json={"target_url": "https://shop.example.com/", "scanner": "owasp-zap"},
    ).json()

    worker = InProcessWorker(poll_seconds=0)
    worker._tick()

    with SessionLocal() as db:
        job = db.get(ScanJob, created["id"])
        assert job.status == ScanStatus.failed
        assert job.error_code == "scanner_unavailable"
        assert job.finished_at is not None


def test_probe_scan_creates_findings_from_a_real_observation(client, auth_headers, public_dns, monkeypatch):
    """The built-in passive module runs without any scanner service."""
    from app.core.db import SessionLocal
    from app.models.entities import Finding, ScanJob
    from app.models.enums import ScanStatus
    from app.scanners.http_probe import HttpSnapshot
    from app.services import scanning as scanning_service
    from app.workers.queue import InProcessWorker

    headers = auth_headers("probe-run")
    project_id = _project(client, headers)
    _authorize(client, headers, project_id)
    created = client.post(
        f"/api/v1/projects/{project_id}/scans",
        headers=headers,
        json={"target_url": "https://shop.example.com/"},
    ).json()
    assert created["scanner"] == "http-probe"

    def fake_fetch(url, guard, max_hops=5):
        return HttpSnapshot(
            url="https://shop.example.com/",
            status=200,
            headers={"server": "nginx/1.18.0"},
            body="<html>ok</html>",
        )

    monkeypatch.setattr(scanning_service, "guarded_fetch", fake_fetch)
    InProcessWorker(poll_seconds=0)._tick()

    with SessionLocal() as db:
        job = db.get(ScanJob, created["id"])
        assert job.status == ScanStatus.completed
        assert job.scanner_version == "0.4.0"
        findings = db.query(Finding).filter(Finding.project_id == project_id).all()
        titles = {f.title for f in findings}
        assert "Missing Content-Security-Policy" in titles
        assert any(f.severity.value in {"low", "medium"} for f in findings)
        assert job.stats["findings_created"] == len(findings)


def test_probe_failure_is_recorded_not_hidden(client, auth_headers, public_dns, monkeypatch):
    from app.core.db import SessionLocal
    from app.models.entities import ScanJob
    from app.models.enums import ScanStatus
    from app.scanners.http_probe import ProbeError
    from app.services import scanning as scanning_service
    from app.workers.queue import InProcessWorker

    headers = auth_headers("probe-fail")
    project_id = _project(client, headers)
    _authorize(client, headers, project_id)
    created = client.post(
        f"/api/v1/projects/{project_id}/scans",
        headers=headers,
        json={"target_url": "https://shop.example.com/"},
    ).json()

    def broken(url, guard, max_hops=5):
        raise ProbeError("request failed: connection reset")

    monkeypatch.setattr(scanning_service, "guarded_fetch", broken)
    InProcessWorker(poll_seconds=0)._tick()

    with SessionLocal() as db:
        job = db.get(ScanJob, created["id"])
        assert job.status == ScanStatus.failed
        assert job.error_code == "scanner_failure"
        assert "connection reset" in job.error_message
