"""Live smoke test: starts the real ASGI server on a socket and drives it over HTTP.

Run from backend/:  python3 scripts/smoke_test.py
"""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("ESA_DATABASE_URL", "sqlite:////tmp/esa-smoke.db")
os.environ.setdefault("ESA_SECRET_KEY", "smoke-test-key")
os.environ.setdefault("ESA_DATA_DIR", "/tmp/esa-smoke-data")

import httpx  # noqa: E402
import uvicorn  # noqa: E402

from app.core.db import Base, engine  # noqa: E402
from app.main import app  # noqa: E402

Base.metadata.create_all(engine)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main() -> int:
    port = free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            if httpx.get(f"{base}/api/v1/health", timeout=0.5).status_code == 200:
                break
        except Exception:  # noqa: BLE001
            time.sleep(0.1)
    else:
        print("FAIL: server did not start")
        return 1

    checks: list[tuple[str, bool, str]] = []
    try:
        with httpx.Client(base_url=base, timeout=10) as client:
            health = client.get("/api/v1/health").json()
            checks.append(("health ok", health["status"] == "ok", json.dumps(health)))

            email = f"smoke-{int(time.time())}@example.com"
            reg = client.post(
                "/api/v1/auth/register",
                json={"organization_name": "Smoke Org", "email": email, "password": "Str0ng-Passw0rd!42"},
            )
            checks.append(("register 201", reg.status_code == 201, str(reg.status_code)))

            login = client.post("/api/v1/auth/login", json={"email": email, "password": "Str0ng-Passw0rd!42"})
            token = login.json().get("access_token", "")
            headers = {"Authorization": f"Bearer {token}"}
            checks.append(("login returns token", bool(token), str(login.status_code)))

            project = client.post("/api/v1/projects", headers=headers, json={"name": "Smoke Store"}).json()
            checks.append(("project created", "id" in project, project.get("name", "")))

            decision = client.post(
                f"/api/v1/projects/{project['id']}/scope/check",
                headers=headers,
                json={"url": "https://shop.example.com/cart"},
            ).json()
            checks.append(
                ("scope refused without authorization", decision.get("reason") == "unauthorized_target", json.dumps(decision))
            )

            audit = client.get("/api/v1/audit", headers=headers).json()
            checks.append(("audit recorded", audit["total"] >= 3, f"total={audit['total']}"))

            caps = client.get("/api/v1/capabilities").json()
            checks.append(
                ("scanner honestly unavailable", caps["scanner"]["state"] == "unavailable", json.dumps(caps["scanner"]))
            )
    finally:
        server.should_exit = True
        thread.join(timeout=5)

    failed = 0
    for name, ok, detail in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
        failed += 0 if ok else 1
    print(f"\n{len(checks) - failed}/{len(checks)} live checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
