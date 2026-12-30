"""End-to-end scope decisions through the API, including expiry and revocation."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone


def _project(client, headers):
    response = client.post(
        "/api/v1/projects", headers=headers, json={"name": f"Scope {uuid.uuid4().hex[:6]}"}
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _authorization(client, headers, project_id, hostname="shop.example.com", days=30, include_subdomains=False):
    expires = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()
    response = client.post(
        f"/api/v1/projects/{project_id}/authorizations",
        headers=headers,
        json={
            "evidence_type": "document",
            "evidence_ref": "SOW-2026-14 signed scope document",
            "evidence_text": "Client authorised testing of shop.example.com between these dates.",
            "granted_by": "client-security@example.com",
            "expires_at": expires,
            "domains": [{"hostname": hostname, "include_subdomains": include_subdomains}],
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _check(client, headers, project_id, url):
    response = client.post(
        f"/api/v1/projects/{project_id}/scope/check", headers=headers, json={"url": url}
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_scope_check_without_authorization_is_refused(client, auth_headers, public_dns):
    headers = auth_headers("noauth")
    project_id = _project(client, headers)
    result = _check(client, headers, project_id, "https://shop.example.com/")
    assert result["allowed"] is False
    assert result["reason"] == "unauthorized_target"


def test_authorized_hostname_is_allowed(client, auth_headers, public_dns):
    headers = auth_headers("authz")
    project_id = _project(client, headers)
    authorization = _authorization(client, headers, project_id)
    assert authorization["status"] == "active"

    result = _check(client, headers, project_id, "https://shop.example.com/cart")
    assert result["allowed"] is True
    assert result["matched_scope"] == "shop.example.com"
    assert result["resolved_ips"] == ["93.184.216.34"]

    detail = client.get(f"/api/v1/projects/{project_id}", headers=headers).json()
    assert detail["authorized_hostnames"] == ["shop.example.com"]


def test_unlisted_hostname_is_invalid_scope(client, auth_headers, public_dns):
    headers = auth_headers("unlisted")
    project_id = _project(client, headers)
    _authorization(client, headers, project_id)
    result = _check(client, headers, project_id, "https://other-shop.example.com/")
    assert result["allowed"] is False
    assert result["reason"] == "invalid_scope"


def test_expired_authorization_blocks_scope(client, auth_headers, public_dns):
    headers = auth_headers("expired")
    project_id = _project(client, headers)
    _authorization(client, headers, project_id)

    from app.core.db import SessionLocal
    from app.models.entities import Authorization

    with SessionLocal() as db:
        row = db.query(Authorization).filter(Authorization.project_id == project_id).one()
        row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()

    result = _check(client, headers, project_id, "https://shop.example.com/")
    assert result["allowed"] is False
    assert result["reason"] == "expired_authorization"


def test_revocation_removes_scope_immediately(client, auth_headers, public_dns):
    headers = auth_headers("revoke")
    project_id = _project(client, headers)
    authorization = _authorization(client, headers, project_id)
    assert _check(client, headers, project_id, "https://shop.example.com/")["allowed"] is True

    revoked = client.post(
        f"/api/v1/projects/{project_id}/authorizations/{authorization['id']}/revoke",
        headers=headers,
        json={"reason": "engagement ended early"},
    )
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"

    result = _check(client, headers, project_id, "https://shop.example.com/")
    assert result["allowed"] is False
    assert result["reason"] == "unauthorized_target"


def test_private_address_target_is_refused(client, auth_headers, monkeypatch):
    from app.security import scope as scope_module

    monkeypatch.setattr(scope_module, "default_resolver", lambda host, timeout: ["10.0.0.7"])
    headers = auth_headers("ssrf")
    project_id = _project(client, headers)
    _authorization(client, headers, project_id, hostname="internal.example.com")

    result = _check(client, headers, project_id, "https://internal.example.com/")
    assert result["allowed"] is False
    assert result["reason"] == "forbidden_network"


def test_authorization_in_the_past_is_rejected(client, auth_headers):
    headers = auth_headers("past")
    project_id = _project(client, headers)
    response = client.post(
        f"/api/v1/projects/{project_id}/authorizations",
        headers=headers,
        json={
            "evidence_type": "contract",
            "evidence_ref": "contract-1",
            "granted_by": "someone@example.com",
            "expires_at": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
            "domains": [{"hostname": "shop.example.com"}],
        },
    )
    assert response.status_code == 422


def test_wildcard_domain_rejected(client, auth_headers):
    headers = auth_headers("wild")
    project_id = _project(client, headers)
    response = client.post(
        f"/api/v1/projects/{project_id}/authorizations",
        headers=headers,
        json={
            "evidence_type": "document",
            "evidence_ref": "ref",
            "granted_by": "client",
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=5)).isoformat(),
            "domains": [{"hostname": "*.example.com"}],
        },
    )
    assert response.status_code == 422


def test_duplicate_hostname_in_payload_conflict(client, auth_headers):
    headers = auth_headers("duphost")
    project_id = _project(client, headers)
    response = client.post(
        f"/api/v1/projects/{project_id}/authorizations",
        headers=headers,
        json={
            "evidence_type": "document",
            "evidence_ref": "ref",
            "granted_by": "client",
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=5)).isoformat(),
            "domains": [{"hostname": "shop.example.com"}, {"hostname": "shop.example.com"}],
        },
    )
    assert response.status_code == 409


def test_evidence_upload_binds_hash(client, auth_headers, tmp_path, monkeypatch):
    from app.core.config import get_settings

    get_settings.cache_clear()
    monkeypatch.setenv("ESA_DATA_DIR", str(tmp_path))
    get_settings.cache_clear()

    headers = auth_headers("evidence")
    project_id = _project(client, headers)
    authorization = _authorization(client, headers, project_id)

    response = client.post(
        f"/api/v1/projects/{project_id}/authorizations/{authorization['id']}/evidence",
        headers=headers,
        files={"file": ("scope.pdf", b"%PDF-1.4 signed scope", "application/pdf")},
    )
    assert response.status_code == 200, response.text
    assert len(response.json()["evidence_sha256"]) == 64

    bad = client.post(
        f"/api/v1/projects/{project_id}/authorizations/{authorization['id']}/evidence",
        headers=headers,
        files={"file": ("scope.exe", b"MZ", "application/octet-stream")},
    )
    assert bad.status_code == 422
    get_settings.cache_clear()
