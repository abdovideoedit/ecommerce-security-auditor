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
        json={"target_url": "https://shop.example.com/"},
    ).json()

    worker = InProcessWorker(poll_seconds=0)
    worker._tick()

    with SessionLocal() as db:
        job = db.get(ScanJob, created["id"])
        assert job.status == ScanStatus.failed
        assert job.error_code == "scanner_unavailable"
        assert job.finished_at is not None
