from __future__ import annotations

import uuid

from sqlalchemy.exc import OperationalError


def test_database_failure_returns_structured_error(client, auth_headers):
    from app.core.db import get_db
    from app.main import app

    class BrokenSession:
        def execute(self, *args, **kwargs):
            raise OperationalError("SELECT 1", {}, Exception("connection lost"))

        def get(self, *args, **kwargs):
            raise OperationalError("SELECT 1", {}, Exception("connection lost"))

    def broken_db():
        yield BrokenSession()

    headers = auth_headers("dbfail")
    app.dependency_overrides[get_db] = broken_db
    try:
        response = client.get("/api/v1/projects", headers=headers)
    finally:
        app.dependency_overrides.pop(get_db, None)

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "database_failure"


def test_unknown_project_returns_not_found(client, auth_headers):
    response = client.get(f"/api/v1/projects/{uuid.uuid4()}", headers=auth_headers("missing"))
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_capabilities_never_claims_a_scanner(client):
    body = client.get("/api/v1/capabilities").json()
    assert body["scanner"]["backend"] == "owasp-zap"
    if not body["scanner"]["configured"]:
        assert body["scanner"]["state"] == "unavailable"


def test_security_headers_present(client):
    response = client.get("/api/v1/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-request-id"]
