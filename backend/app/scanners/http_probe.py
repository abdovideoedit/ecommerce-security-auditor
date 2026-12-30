"""Passive HTTP security checks against an authorised target.

This is the "custom security checks" part of the engine. It makes one GET to a URL that
has already passed the scope guard, re-validates every redirect, never submits a form,
never guesses a password, never touches a cart or an order, and never sends a payment.

Every check is a pure function over a captured response, so the behaviour is testable
without a network and nothing is invented at run time.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from app.scanners.base import RawAlert

MAX_BODY_BYTES = 200_000
USER_AGENT = "ECommerceSecurityAuditor/0.4 (authorised passive assessment)"

SECURITY_HEADERS = {
    "strict-transport-security": (
        "Missing Strict-Transport-Security",
        "The response does not set HSTS, so a browser may be downgraded to plain HTTP.",
        "Send Strict-Transport-Security with a max-age of at least six months on every HTTPS response.",
    ),
    "content-security-policy": (
        "Missing Content-Security-Policy",
        "Without a CSP the browser will execute any script an injection manages to place on the page.",
        "Define a Content-Security-Policy that disallows inline script and unexpected origins.",
    ),
    "x-content-type-options": (
        "Missing X-Content-Type-Options",
        "Browsers may sniff a response into a different content type than declared.",
        "Send X-Content-Type-Options: nosniff.",
    ),
    "x-frame-options": (
        "Missing clickjacking protection",
        "Without X-Frame-Options or a frame-ancestors directive the page can be framed by another site.",
        "Send X-Frame-Options: DENY or use CSP frame-ancestors.",
    ),
    "referrer-policy": (
        "Missing Referrer-Policy",
        "Full URLs, which can contain order or session identifiers, may leak to third parties.",
        "Send Referrer-Policy: no-referrer or strict-origin-when-cross-origin.",
    ),
}

DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator")
STACK_TRACE_PATTERNS = (
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r"(?i)at [\w.$]+\((?:[\w.]+\.java:\d+)\)"),
    re.compile(r"(?i)stack trace:"),
    re.compile(r"(?i)sql syntax.*?error"),
    re.compile(r"(?i)warning: mysql_"),
)


@dataclass
class HttpSnapshot:
    url: str
    status: int
    headers: dict[str, str]
    body: str
    history: list[str] = field(default_factory=list)

    @property
    def scheme(self) -> str:
        return urlsplit(self.url).scheme.lower()


def _alert(name: str, risk: str, evidence: str, solution: str, url: str, parameter: str = "") -> RawAlert:
    return RawAlert(
        rule_id=hashlib.sha256(f"{name}|{url}".encode()).hexdigest()[:16],
        name=name,
        risk=risk,
        confidence="high",
        url=url,
        method="GET",
        parameter=parameter,
        evidence=evidence,
        description=f"Passive observation on {url}.",
        solution=solution,
        reference="OWASP WSTG",
        cwe_id="",
        plugin_id=hashlib.sha256(name.encode()).hexdigest()[:12],
    )


def check_transport(snapshot: HttpSnapshot) -> list[RawAlert]:
    alerts: list[RawAlert] = []
    if snapshot.scheme != "https":
        alerts.append(
            _alert(
                "Page served over plain HTTP",
                "Medium",
                f"{snapshot.url} answered over {snapshot.scheme}.",
                "Serve the site over HTTPS only and redirect HTTP to it.",
                snapshot.url,
            )
        )
        return alerts
    hsts = snapshot.headers.get("strict-transport-security", "")
    if hsts:
        match = re.search(r"max-age=(\d+)", hsts)
        if match and int(match.group(1)) < 15552000:
            alerts.append(
                _alert(
                    "Short HSTS max-age",
                    "Low",
                    f"Strict-Transport-Security: {hsts}",
                    "Raise max-age to at least 15552000 seconds.",
                    snapshot.url,
                )
            )
    return alerts


def check_headers(snapshot: HttpSnapshot) -> list[RawAlert]:
    alerts: list[RawAlert] = []
    for header, (name, description, fix) in SECURITY_HEADERS.items():
        if header == "strict-transport-security" and snapshot.scheme != "https":
            continue
        if header not in snapshot.headers:
            alert = _alert(name, "Low" if header != "content-security-policy" else "Medium", description, fix, snapshot.url)
            alerts.append(alert)
    return alerts


def check_cookies(snapshot: HttpSnapshot) -> list[RawAlert]:
    alerts: list[RawAlert] = []
    raw = snapshot.headers.get("set-cookie", "")
    if not raw:
        return alerts
    for cookie in re.split(r",(?=[^;]+=)", raw):
        name = cookie.split("=", 1)[0].strip()
        if not name:
            continue
        lowered = cookie.lower()
        problems = []
        if "secure" not in lowered:
            problems.append("no Secure")
        if "httponly" not in lowered:
            problems.append("no HttpOnly")
        if "samesite" not in lowered:
            problems.append("no SameSite")
        if problems:
            alerts.append(
                _alert(
                    f"Cookie missing attributes: {name}",
                    "Medium" if "httponly" in problems[0] else "Low",
                    f"Set-Cookie for {name}: {', '.join(problems)}",
                    "Set Secure, HttpOnly and SameSite on session cookies.",
                    snapshot.url,
                    parameter=name,
                )
            )
    return alerts


def check_cors(snapshot: HttpSnapshot) -> list[RawAlert]:
    origin = snapshot.headers.get("access-control-allow-origin", "")
    credentials = snapshot.headers.get("access-control-allow-credentials", "").lower()
    if origin.strip() == "*" and credentials == "true":
        return [
            _alert(
                "CORS allows any origin with credentials",
                "High",
                "Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true",
                "Never combine a wildcard origin with credentials; echo only known origins.",
                snapshot.url,
            )
        ]
    if origin.strip() == "*":
        return [
            _alert(
                "CORS allows any origin",
                "Low",
                "Access-Control-Allow-Origin: *",
                "Restrict the allowed origins to the ones that need access.",
                snapshot.url,
            )
        ]
    return []


def check_disclosure(snapshot: HttpSnapshot) -> list[RawAlert]:
    alerts: list[RawAlert] = []
    for header in DISCLOSURE_HEADERS:
        if header in snapshot.headers:
            alerts.append(
                _alert(
                    f"Technology disclosed in {header}",
                    "Informational",
                    f"{header}: {snapshot.headers[header]}",
                    "Remove or generalise version-bearing headers.",
                    snapshot.url,
                )
            )
    for pattern in STACK_TRACE_PATTERNS:
        if pattern.search(snapshot.body):
            alerts.append(
                _alert(
                    "Error output discloses internals",
                    "Medium",
                    f"Response body matched {pattern.pattern!r}",
                    "Return a generic error page and log details server side.",
                    snapshot.url,
                )
            )
            break
    return alerts


CHECKS = (check_transport, check_headers, check_cookies, check_cors, check_disclosure)


def analyse(snapshot: HttpSnapshot) -> list[RawAlert]:
    alerts: list[RawAlert] = []
    for check in CHECKS:
        alerts.extend(check(snapshot))
    return alerts


class ProbeError(Exception):
    pass


def guarded_fetch(url: str, guard, *, max_hops: int = 5) -> HttpSnapshot:
    """One GET, redirects re-validated hop by hop against the same scope guard."""
    history: list[str] = []
    current = url
    for _ in range(max_hops + 1):
        target = guard.validate(current)
        try:
            with httpx.Client(follow_redirects=False, timeout=20.0, headers={"User-Agent": USER_AGENT}) as client:
                response = client.get(target.url)
        except httpx.HTTPError as exc:
            raise ProbeError(f"request failed: {exc}") from exc
        if response.is_redirect:
            location = response.headers.get("location", "")
            if not location:
                raise ProbeError("redirect without a location header")
            history.append(target.url)
            # a Location may be relative; resolve it before the scope check so the guard
            # sees a full URL and cannot be fooled by a relative hop
            absolute = urljoin(target.url, location)
            next_target = guard.validate_redirect(guard.validate(current), absolute)
            current = next_target.url
            continue
        body = response.text[:MAX_BODY_BYTES]
        headers = {k.lower(): v for k, v in response.headers.items()}
        return HttpSnapshot(url=str(response.url), status=response.status_code, headers=headers, body=body, history=history)
    raise ProbeError("too many redirects")
