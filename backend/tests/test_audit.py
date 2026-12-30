from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone


def test_actions_are_audited(client, auth_headers, public_dns):
    headers = auth_headers("audit")
    project = client.post("/api/v1/projects", headers=headers, json={"name": f"Audit {uuid.uuid4().hex[:6]}"}).json()
    client.post(
        f"/api/v1/projects/{project['id']}/authorizations",
        headers=headers,
        json={
            "evidence_type": "email",
            "evidence_ref": "email thread 42",
            "granted_by": "client@example.com",
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=10)).isoformat(),
            "domains": [{"hostname": "shop.example.com"}],
        },
    )
    client.post(
        f"/api/v1/projects/{project['id']}/scope/check",
        headers=headers,
        json={"url": "https://not-allowed.example.org/"},
    )

    entries = client.get("/api/v1/audit", headers=headers).json()["items"]
    actions = [e["action"] for e in entries]
    assert "project.create" in actions
    assert "authorization.create" in actions
    assert "scope.check" in actions

    denied = [e for e in entries if e["action"] == "scope.check" and e["outcome"] == "denied"]
    assert len(denied) == 1


def test_audit_is_tenant_scoped(client, auth_headers):
    a = auth_headers("audit-a")
    b = auth_headers("audit-b")
    client.post("/api/v1/projects", headers=a, json={"name": f"OnlyA {uuid.uuid4().hex[:6]}"})
    entries_b = client.get("/api/v1/audit", headers=b).json()["items"]
    assert all(e["action"] != "project.create" for e in entries_b)
