"""Turn raw scanner alerts into findings: severity mapping, fingerprint, redaction.

Every function here is pure so the behaviour is testable without a scanner.
"""
from __future__ import annotations

import hashlib
import re

from app.models.enums import Severity
from app.scanners.base import RawAlert

RISK_TO_SEVERITY = {
    "critical": Severity.critical,
    "high": Severity.high,
    "medium": Severity.medium,
    "low": Severity.low,
    "informational": Severity.informational,
    "info": Severity.informational,
}

CONFIDENCE_TO_SCORE = {
    "confirmed": 95,
    "high": 80,
    "medium": 55,
    "low": 30,
    "false positive": 5,
}

# OWASP Top 10 2021 mapping for the ZAP rule families that carry a stable prefix.
OWASP_HINTS = (
    ("sql", "A03:2021 Injection"),
    ("xss", "A03:2021 Injection"),
    ("cross site scripting", "A03:2021 Injection"),
    ("command injection", "A03:2021 Injection"),
    ("path traversal", "A01:2021 Broken Access Control"),
    ("directory browsing", "A01:2021 Broken Access Control"),
    ("idor", "A01:2021 Broken Access Control"),
    ("csrf", "A01:2021 Broken Access Control"),
    ("authentication", "A07:2021 Identification and Authentication Failures"),
    ("session", "A07:2021 Identification and Authentication Failures"),
    ("cookie", "A05:2021 Security Misconfiguration"),
    ("header", "A05:2021 Security Misconfiguration"),
    ("cors", "A05:2021 Security Misconfiguration"),
    ("tls", "A02:2021 Cryptographic Failures"),
    ("ssl", "A02:2021 Cryptographic Failures"),
    ("information disclosure", "A05:2021 Security Misconfiguration"),
    ("content security policy", "A05:2021 Security Misconfiguration"),
    ("vulnerable", "A06:2021 Vulnerable and Outdated Components"),
)

# Patterns whose matched text must never reach a report.
REDACTION_PATTERNS = (
    (re.compile(r"(?i)(set-cookie\s*:\s*)([^\r\n]+)"), r"\1[redacted-cookie]"),
    (re.compile(r"(?i)(authorization\s*:\s*)(bearer|basic)\s+[A-Za-z0-9._\-+/=]+"), r"\1\2 [redacted-token]"),
    (re.compile(r"(?i)(password=)[^&\s\"']+"), r"\1[redacted]"),
    (re.compile(r"(?i)(api[_-]?key=)[^&\s\"']+"), r"\1[redacted]"),
    (re.compile(r"\b(?:\d[ -]*?){13,19}\b"), "[redacted-card]"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[redacted-email]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"), "[redacted-jwt]"),
)


def severity_for(risk: str) -> Severity:
    return RISK_TO_SEVERITY.get((risk or "").strip().lower(), Severity.informational)


def confidence_score(confidence: str) -> int:
    return CONFIDENCE_TO_SCORE.get((confidence or "").strip().lower(), 50)


def owasp_category(alert: RawAlert) -> str:
    # hyphens and underscores would otherwise hide phrases like "Content-Security-Policy"
    haystack = f"{alert.name} {alert.description} {alert.reference}".lower().replace("-", " ").replace("_", " ")
    for needle, category in OWASP_HINTS:
        if needle in haystack:
            return category
    return "Unmapped"


def redact(text: str, limit: int = 4000) -> str:
    if not text:
        return ""
    out = text
    for pattern, replacement in REDACTION_PATTERNS:
        out = pattern.sub(replacement, out)
    return out[:limit]


def fingerprint(alert: RawAlert) -> str:
    """Stable per project: same rule on the same asset and parameter is one finding."""
    key = "|".join(
        [
            (alert.plugin_id or alert.rule_id or alert.name).strip().lower(),
            (alert.method or "GET").strip().upper(),
            _normalise_url(alert.url),
            (alert.parameter or "").strip().lower(),
        ]
    )
    return hashlib.sha256(key.encode()).hexdigest()


def _normalise_url(url: str) -> str:
    base = (url or "").split("#", 1)[0].split("?", 1)[0]
    return base.rstrip("/").lower()


def to_finding_fields(alert: RawAlert) -> dict:
    """The columns a Finding row is built from, with evidence already redacted."""
    return {
        "fingerprint": fingerprint(alert),
        "title": alert.name[:300],
        "description": redact(alert.description),
        "asset": alert.url[:2000],
        "severity": severity_for(alert.risk),
        "confidence": confidence_score(alert.confidence),
        "owasp_category": owasp_category(alert),
        "remediation": redact(alert.solution),
        "business_impact": _impact_for(severity_for(alert.risk)),
        "evidence_text": redact(
            "\n".join(
                part
                for part in [
                    f"{alert.method} {alert.url}",
                    f"parameter: {alert.parameter}" if alert.parameter else "",
                    f"CWE: {alert.cwe_id}" if alert.cwe_id else "",
                    alert.evidence,
                ]
                if part
            )
        ),
    }


def _impact_for(severity: Severity) -> str:
    return {
        Severity.critical: "Direct path to customer data or payment flow compromise; treat as a release blocker.",
        Severity.high: "Exploitable with limited effort and reaches user or order data.",
        Severity.medium: "Needs specific conditions, but weakens the store's defences.",
        Severity.low: "Limited direct impact; contributes to a larger chain.",
        Severity.informational: "Observation, no direct security impact.",
    }[severity]
