from __future__ import annotations

import uuid


def test_health(client):
    body = client.get("/api/v1/health").json()
    assert body["status"] == "ok"
    assert body["database"] == "up"


def test_register_login_me(client):
    email = f"owner-{uuid.uuid4().hex[:8]}@example.com"
    reg = client.post(
        "/api/v1/auth/register",
        json={"organization_name": "Acme Retail", "email": email, "password": "Str0ng-Passw0rd!42"},
    )
    assert reg.status_code == 201, reg.text
    assert reg.json()["role"] == "owner"

    login = client.post("/api/v1/auth/login", json={"email": email, "password": "Str0ng-Passw0rd!42"})
    assert login.status_code == 200
    token = login.json()["access_token"]

    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == email


def test_duplicate_email_rejected(client):
    email = f"dup-{uuid.uuid4().hex[:8]}@example.com"
    payload = {"organization_name": "First Org", "email": email, "password": "Str0ng-Passw0rd!42"}
    assert client.post("/api/v1/auth/register", json=payload).status_code == 201
    payload["organization_name"] = "Second Org"
    second = client.post("/api/v1/auth/register", json=payload)
    assert second.status_code == 409
    assert second.json()["error"]["code"] == "conflict"


def test_weak_password_rejected(client):
    response = client.post(
        "/api/v1/auth/register",
        json={"organization_name": "Weak Org", "email": f"weak-{uuid.uuid4().hex[:6]}@example.com", "password": "alllowercase"},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_api_input"


def test_bad_credentials_and_rate_limit(client):
    email = f"rl-{uuid.uuid4().hex[:8]}@example.com"
    client.post("/api/v1/auth/register", json={"organization_name": "RL Org", "email": email, "password": "Str0ng-Passw0rd!42"})
    codes = []
    for _ in range(10):
        codes.append(client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password-123"}).status_code)
    assert 401 in codes
    assert codes[-1] == 429


def test_missing_token_is_unauthenticated(client):
    response = client.get("/api/v1/projects")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


def test_tampered_token_rejected(client):
    response = client.get("/api/v1/projects", headers={"Authorization": "Bearer not-a-real-token"})
    assert response.status_code == 401
