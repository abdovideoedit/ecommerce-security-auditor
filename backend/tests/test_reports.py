from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone


def _project(client, headers):
    return client.post("/api/v1/projects", headers=headers, json={"name": f"Rep {uuid.uuid4().hex[:6]}"}).json()["id"]


def _seed(project_id: str, *, completed: bool = True, findings: int = 1, title_prefix: str = "Finding"):
    from app.core.db import SessionLocal
    from app.models.entities import Authorization, Evidence, Finding, ScanJob
    from app.models.enums import EvidenceType, ScanProfile, ScanStatus, Severity

    with SessionLocal() as db:
        authorization = db.execute(
            __import__("sqlalchemy").select(Authorization).where(Authorization.project_id == project_id)
        ).scalars().first()
        if authorization is None:
            authorization = Authorization(
                project_id=project_id,
                evidence_type=EvidenceType.document,
                evidence_ref="SOW-1",
                granted_by="client@example.com",
                expires_at=datetime.now(timezone.utc) + timedelta(days=10),
            )
            db.add(authorization)
            db.flush()
        job = ScanJob(
            project_id=project_id,
            authorization_id=authorization.id,
            target_url="https://shop.example.com/",
            target_hostname="shop.example.com",
            profile=ScanProfile.passive,
            status=ScanStatus.completed if completed else ScanStatus.failed,
            scanner="http-probe",
            scanner_version="0.4.0",
            finished_at=datetime.now(timezone.utc),
        )
        db.add(job)
        db.flush()
        for i in range(findings):
            finding = Finding(
                project_id=project_id,
                scan_job_id=job.id,
                fingerprint=hashlib.sha256(f"{title_prefix}-{i}-{uuid.uuid4()}".encode()).hexdigest(),
                title=f"{title_prefix} {i}",
                description="d",
                asset="https://shop.example.com/",
                severity=Severity.medium,
                confidence=80,
                owasp_category="A05:2021 Security Misconfiguration",
                remediation="fix it",
            )
            db.add(finding)
            db.flush()
            db.add(Evidence(finding_id=finding.id, kind="scanner_alert", redacted_content="evidence", sha256="abc"))
        db.commit()
        return job.id


def test_json_report_round_trips(client, auth_headers):
    headers = auth_headers("rep-json")
    project_id = _project(client, headers)
    _seed(project_id)

    created = client.post(f"/api/v1/projects/{project_id}/reports", headers=headers, json={"format": "json", "language": "en"})
    assert created.status_code == 201, created.text
    body = created.json()
    assert len(body["sha256"]) == 64

    download = client.get(f"/api/v1/projects/{project_id}/reports/{body['id']}/download", headers=headers)
    assert download.status_code == 200
    assert download.headers["content-type"].startswith("application/json")
    assert hashlib.sha256(download.content).hexdigest() == body["sha256"]

    import json as jsonlib

    document = jsonlib.loads(download.content)
    assert document["project"]["id"] == project_id
    assert document["summary"]["findings"] == 1
    assert document["findings"][0]["evidence"] == "evidence"
    assert document["limitations"]


def test_html_report_is_self_contained_and_rtl(client, auth_headers):
    headers = auth_headers("rep-html")
    project_id = _project(client, headers)
    _seed(project_id)
    created = client.post(f"/api/v1/projects/{project_id}/reports", headers=headers, json={"format": "html", "language": "ar"}).json()
    download = client.get(f"/api/v1/projects/{project_id}/reports/{created['id']}/download", headers=headers)
    body = download.content.decode("utf-8")
    assert 'dir="rtl"' in body
    assert "http://" not in body.replace("http://www.w3.org", "")  # no external subresources
    assert "تقرير تقييم أمني" in body


def test_pdf_report_is_a_real_pdf(client, auth_headers):
    headers = auth_headers("rep-pdf")
    project_id = _project(client, headers)
    _seed(project_id)
    created = client.post(f"/api/v1/projects/{project_id}/reports", headers=headers, json={"format": "pdf", "language": "ar"}).json()
    download = client.get(f"/api/v1/projects/{project_id}/reports/{created['id']}/download", headers=headers)
    assert download.status_code == 200
    assert download.headers["content-type"] == "application/pdf"
    assert download.content.startswith(b"%PDF")
    assert len(download.content) > 3000


def test_report_without_a_scan_still_generates(client, auth_headers):
    headers = auth_headers("rep-noscan")
    project_id = _project(client, headers)
    created = client.post(f"/api/v1/projects/{project_id}/reports", headers=headers, json={"format": "json", "language": "en"})
    assert created.status_code == 201
    download = client.get(f"/api/v1/projects/{project_id}/reports/{created.json()['id']}/download", headers=headers)
    import json as jsonlib

    document = jsonlib.loads(download.content)
    assert document["scan"] is None
    assert document["summary"]["findings"] == 0


def test_comparison_between_two_scans(client, auth_headers):
    headers = auth_headers("rep-compare")
    project_id = _project(client, headers)
    _seed(project_id, findings=2, title_prefix="Old")
    _seed(project_id, findings=1, title_prefix="New")

    created = client.post(f"/api/v1/projects/{project_id}/reports", headers=headers, json={"format": "json", "language": "en"}).json()
    download = client.get(f"/api/v1/projects/{project_id}/reports/{created['id']}/download", headers=headers)
    import json as jsonlib

    comparison = jsonlib.loads(download.content)["comparison"]
    assert comparison["available"] is True
    assert len(comparison["new"]) == 1
    assert len(comparison["resolved"]) == 2
    assert comparison["still_open"] == []


def test_unknown_report_is_not_found(client, auth_headers):
    headers = auth_headers("rep-missing")
    project_id = _project(client, headers)
    response = client.get(f"/api/v1/projects/{project_id}/reports/{uuid.uuid4()}/download", headers=headers)
    assert response.status_code == 404
