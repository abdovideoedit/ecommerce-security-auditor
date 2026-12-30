from __future__ import annotations

import uuid


def _project(client, headers, name: str | None = None):
    return client.post(
        "/api/v1/projects",
        headers=headers,
        json={"name": name or f"Store {uuid.uuid4().hex[:6]}", "description": "own store"},
    )


def test_create_and_list_project(client, auth_headers):
    headers = auth_headers("proj")
    created = _project(client, headers)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["authorized_hostnames"] == []
    assert body["scan_count"] == 0

    listing = client.get("/api/v1/projects", headers=headers)
    assert listing.status_code == 200
    assert listing.json()["total"] == 1


def test_project_is_tenant_isolated(client, auth_headers):
    owner_a = auth_headers("tenant-a")
    owner_b = auth_headers("tenant-b")
    project = _project(client, owner_a).json()

    assert client.get(f"/api/v1/projects/{project['id']}", headers=owner_b).status_code == 404
    assert client.get("/api/v1/projects", headers=owner_b).json()["total"] == 0


def test_duplicate_project_name_conflict(client, auth_headers):
    headers = auth_headers("dupproj")
    name = f"Store {uuid.uuid4().hex[:6]}"
    assert _project(client, headers, name).status_code == 201
    second = _project(client, headers, name)
    assert second.status_code == 409


def test_invalid_project_payload(client, auth_headers):
    response = client.post("/api/v1/projects", headers=auth_headers("bad"), json={"name": "x"})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_api_input"


def test_viewer_role_cannot_create(client, register):
    account = register("viewer")
    headers = {"Authorization": f"Bearer {account['token']}"}
    # demote in place through the database to exercise the role dependency
    from app.core.db import SessionLocal
    from app.models.entities import User
    from app.models.enums import Role

    with SessionLocal() as db:
        user = db.get(User, account["user"]["id"])
        user.role = Role.viewer
        db.commit()

    response = _project(client, headers)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden"


def test_project_list_carries_authorized_hostnames(client, auth_headers, public_dns):
    from datetime import datetime, timedelta, timezone

    headers = auth_headers("listhosts")
    project = _project(client, headers).json()
    client.post(
        f"/api/v1/projects/{project['id']}/authorizations",
        headers=headers,
        json={
            "evidence_type": "document",
            "evidence_ref": "ref-1",
            "granted_by": "client@example.com",
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=5)).isoformat(),
            "domains": [{"hostname": "shop.example.com"}],
        },
    )
    listing = client.get("/api/v1/projects", headers=headers).json()
    assert listing["items"][0]["authorized_hostnames"] == ["shop.example.com"]
