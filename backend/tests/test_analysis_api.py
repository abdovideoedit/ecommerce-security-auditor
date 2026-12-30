from __future__ import annotations

import hashlib
import uuid

import pytest


def _project(client, headers):
    return client.post("/api/v1/projects", headers=headers, json={"name": f"AI {uuid.uuid4().hex[:6]}"}).json()["id"]


def _seed_finding(project_id: str, evidence: str = "GET /cart?id=1 - reflected payload"):
    """Insert a finding and its evidence directly; scans cannot run without ZAP."""
    from datetime import datetime, timedelta, timezone

    from app.core.db import SessionLocal
    from app.models.entities import Authorization, Evidence, Finding, ScanJob
    from app.models.enums import EvidenceType, ScanProfile, ScanStatus, Severity

    with SessionLocal() as db:
        authorization = Authorization(
            project_id=project_id,
            evidence_type=EvidenceType.document,
            evidence_ref="test-scope",
            granted_by="client@example.com",
            expires_at=datetime.now(timezone.utc) + timedelta(days=7),
        )
        db.add(authorization)
        db.flush()
        job = ScanJob(
            project_id=project_id,
            authorization_id=authorization.id,
            target_url="https://shop.example.com/cart",
            target_hostname="shop.example.com",
            profile=ScanProfile.passive,
            status=ScanStatus.completed,
            scanner="owasp-zap",
        )
        db.add(job)
        db.flush()
        finding = Finding(
            project_id=project_id,
            scan_job_id=job.id,
            fingerprint=hashlib.sha256(str(uuid.uuid4()).encode()).hexdigest(),
            title="Cross Site Scripting (Reflected)",
            description="The parameter is reflected without encoding.",
            asset="https://shop.example.com/cart",
            severity=Severity.high,
            confidence=80,
            owasp_category="A03:2021 Injection",
            remediation="Encode output.",
        )
        db.add(finding)
        db.flush()
        db.add(
            Evidence(
                finding_id=finding.id,
                kind="scanner_alert",
                redacted_content=evidence,
                sha256=hashlib.sha256(evidence.encode()).hexdigest(),
            )
        )
        db.commit()
        return finding.id


def test_analysis_without_findings_is_refused(client, auth_headers):
    headers = auth_headers("ai-empty")
    project_id = _project(client, headers)
    response = client.post(f"/api/v1/projects/{project_id}/analysis", headers=headers, json={"language": "en"})
    assert response.status_code == 409


def test_template_fallback_when_no_model_is_configured(client, auth_headers):
    headers = auth_headers("ai-template")
    project_id = _project(client, headers)
    finding_id = _seed_finding(project_id)

    response = client.post(f"/api/v1/projects/{project_id}/analysis", headers=headers, json={"language": "en"})
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["source"] == "template"
    assert body["model_name"] == ""
    assert body["findings_analyzed"] == 1
    assert len(body["items"]) == 1
    item = body["items"][0]
    assert item["finding_id"] == finding_id
    assert item["evidence_sha256"] == hashlib.sha256(b"GET /cart?id=1 - reflected payload").hexdigest()
    assert "Cross Site Scripting" in item["explanation"]
    assert body["executive_summary"]

    latest = client.get(f"/api/v1/projects/{project_id}/analysis", headers=headers)
    assert latest.status_code == 200
    assert latest.json()["id"] == body["id"]


class _FakeProvider:
    name = "fake"
    model = "fake-model"

    def __init__(self, payload: str):
        self.payload = payload

    def is_configured(self) -> bool:
        return True

    def complete(self, messages, *, max_tokens: int = 1500) -> str:
        return self.payload


def test_model_path_is_used_and_recorded(client, auth_headers, monkeypatch):
    from app.services import analysis as analysis_service

    headers = auth_headers("ai-model")
    project_id = _project(client, headers)
    finding_id = _seed_finding(project_id)

    payload = (
        '{"summary":"one finding","executive_summary":"fix it","items":[{"finding_id":"%s",'
        '"explanation":"reflected input","business_impact":"session theft","remediation":"encode",'
        '"priority":"immediate","false_positive_likelihood":"low"}]}' % finding_id
    )
    monkeypatch.setattr(analysis_service, "get_provider", lambda: _FakeProvider(payload))

    response = client.post(f"/api/v1/projects/{project_id}/analysis", headers=headers, json={"language": "en"})
    assert response.status_code == 201
    body = response.json()
    assert body["source"] == "model"
    assert body["model_name"] == "fake-model"
    assert body["items"][0]["priority"] == "immediate"


def test_invented_finding_id_falls_back_instead_of_storing_it(client, auth_headers, monkeypatch):
    from app.services import analysis as analysis_service

    headers = auth_headers("ai-invent")
    project_id = _project(client, headers)
    finding_id = _seed_finding(project_id)

    payload = '{"summary":"s","executive_summary":"e","items":[{"finding_id":"invented-id","explanation":"x"}]}'
    monkeypatch.setattr(analysis_service, "get_provider", lambda: _FakeProvider(payload))

    response = client.post(f"/api/v1/projects/{project_id}/analysis", headers=headers, json={"language": "en"})
    assert response.status_code == 201
    body = response.json()
    assert body["source"] == "template"
    assert body["note"].startswith("model_unavailable:InvalidModelOutput")
    assert [i["finding_id"] for i in body["items"]] == [finding_id]


def test_capabilities_report_ai_state(client):
    body = client.get("/api/v1/capabilities").json()
    assert body["ai"]["fallback"] == "deterministic_template"
    if not body["ai"]["configured"]:
        assert body["ai"]["state"] == "unavailable"
