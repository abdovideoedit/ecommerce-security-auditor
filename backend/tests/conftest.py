"""Test bootstrap. Runs on an in-memory SQLite database with a fake DNS resolver."""
from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

os.environ.setdefault("ESA_DATABASE_URL", "sqlite://")
os.environ.setdefault("ESA_SECRET_KEY", "test-secret-key-not-for-production")
os.environ.setdefault("ESA_ENVIRONMENT", "test")
os.environ.setdefault("ESA_DATA_DIR", "/tmp/esa-test-data")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core.db import Base, engine  # noqa: E402
from app.main import app  # noqa: E402

PUBLIC_IP = "93.184.216.34"


@pytest.fixture(scope="session", autouse=True)
def _schema():
    Base.metadata.create_all(engine)
    yield


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def public_dns(monkeypatch):
    """Every hostname resolves to a public address unless a test says otherwise."""
    from app.security import scope

    def _resolver(hostname: str, timeout: float) -> list[str]:
        return [PUBLIC_IP]

    monkeypatch.setattr(scope, "default_resolver", _resolver)
    return _resolver


@pytest.fixture()
def register(client):
    def _register(prefix: str = "org") -> dict:
        suffix = uuid.uuid4().hex[:8]
        email = f"{prefix}-{suffix}@example.com"
        password = "Str0ng-Passw0rd!42"
        response = client.post(
            "/api/v1/auth/register",
            json={
                "organization_name": f"{prefix.title()} {suffix}",
                "email": email,
                "password": password,
                "full_name": "Test Owner",
            },
        )
        assert response.status_code == 201, response.text
        token = client.post("/api/v1/auth/login", json={"email": email, "password": password}).json()["access_token"]
        return {"email": email, "password": password, "token": token, "user": response.json()}

    return _register


@pytest.fixture()
def auth_headers(register):
    def _headers(prefix: str = "org") -> dict:
        return {"Authorization": f"Bearer {register(prefix)['token']}"}

    return _headers
