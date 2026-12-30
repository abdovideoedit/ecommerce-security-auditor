from __future__ import annotations

import pytest

from app.scanners.http_probe import (
    HttpSnapshot,
    analyse,
    check_cookies,
    check_cors,
    check_disclosure,
    check_headers,
    check_transport,
)


def _snapshot(**kw) -> HttpSnapshot:
    base = dict(
        url="https://shop.example.com/",
        status=200,
        headers={
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
        },
        body="<html>ok</html>",
    )
    base.update(kw)
    return HttpSnapshot(**base)


def test_a_clean_response_produces_no_findings():
    assert analyse(_snapshot()) == []


def test_plain_http_is_reported():
    alerts = check_transport(_snapshot(url="http://shop.example.com/"))
    assert [a.name for a in alerts] == ["Page served over plain HTTP"]
    assert alerts[0].risk == "Medium"


def test_missing_security_headers_are_reported():
    alerts = check_headers(_snapshot(headers={}))
    names = {a.name for a in alerts}
    assert "Missing Content-Security-Policy" in names
    assert "Missing clickjacking protection" in names
    assert "Missing Strict-Transport-Security" in names


def test_short_hsts_is_reported():
    alerts = check_transport(_snapshot(headers={"strict-transport-security": "max-age=600"}))
    assert alerts and alerts[0].name == "Short HSTS max-age"


def test_cookie_attributes_are_checked():
    alerts = check_cookies(_snapshot(headers={"set-cookie": "session=abc; Path=/"}))
    assert len(alerts) == 1
    assert "session" in alerts[0].name
    assert "no HttpOnly" in alerts[0].evidence

    clean = check_cookies(_snapshot(headers={"set-cookie": "session=abc; Secure; HttpOnly; SameSite=Lax"}))
    assert clean == []


def test_wildcard_cors_with_credentials_is_high():
    alerts = check_cors(
        _snapshot(
            headers={
                "access-control-allow-origin": "*",
                "access-control-allow-credentials": "true",
            }
        )
    )
    assert alerts[0].risk == "High"


def test_plain_wildcard_cors_is_low():
    alerts = check_cors(_snapshot(headers={"access-control-allow-origin": "*"}))
    assert alerts[0].risk == "Low"


def test_technology_disclosure_is_informational():
    alerts = check_disclosure(_snapshot(headers={"server": "nginx/1.18.0"}))
    assert alerts[0].risk == "Informational"
    assert "server" in alerts[0].name


def test_stack_trace_in_body_is_reported():
    body = "Traceback (most recent call last):\n  File app.py line 4"
    alerts = check_disclosure(_snapshot(body=body))
    assert any(a.name == "Error output discloses internals" for a in alerts)


def test_findings_carry_a_reference_and_solution():
    for alert in analyse(_snapshot(headers={})):
        assert alert.solution
        assert alert.reference == "OWSTG" or alert.reference == "OWASP WSTG"


def test_relative_redirect_is_resolved_before_the_scope_check(monkeypatch):
    """A Location of "/ar" must become an absolute URL, not fail as a missing hostname."""
    import httpx

    from app.scanners.http_probe import guarded_fetch

    class FakeGuard:
        def validate(self, url, resolve=True):
            class T:
                def __init__(self, u):
                    self.url = u

            return T(url)

        def validate_redirect(self, current, location, hop=0):
            assert location.startswith("https://"), location
            class T:
                def __init__(self, u):
                    self.url = u

            return T(location)

    class FakeResponse:
        def __init__(self, status, headers, url):
            self.status_code = status
            self.headers = headers
            self.url = url
            self.text = ""
            self.is_redirect = status in (301, 302, 303, 307, 308)

    calls = {"n": 0}

    def fake_get(self, url):
        calls["n"] += 1
        if calls["n"] == 1:
            return FakeResponse(307, {"location": "/ar"}, url)
        return FakeResponse(200, {"x-frame-options": "DENY"}, url)

    monkeypatch.setattr(httpx.Client, "get", fake_get)
    snapshot = guarded_fetch("https://shop.example.com/", FakeGuard())
    assert snapshot.status == 200
    assert snapshot.history == ["https://shop.example.com/"]
