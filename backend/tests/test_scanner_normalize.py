from __future__ import annotations

from app.models.enums import Severity
from app.scanners.base import RawAlert
from app.scanners.normalize import (
    confidence_score,
    fingerprint,
    owasp_category,
    redact,
    severity_for,
    to_finding_fields,
)


def _alert(**kwargs) -> RawAlert:
    base = dict(
        rule_id="40018",
        name="SQL Injection",
        risk="High",
        confidence="High",
        url="https://shop.example.com/product?id=1",
        method="GET",
        parameter="id",
        evidence="id=1' OR '1'='1",
        description="SQL injection may be possible.",
        solution="Use parameterised queries.",
        reference="https://owasp.org/www-community/attacks/SQL_Injection",
        cwe_id="89",
        plugin_id="40018",
    )
    base.update(kwargs)
    return RawAlert(**base)


def test_severity_mapping_is_case_insensitive():
    assert severity_for("High") is Severity.high
    assert severity_for("informational") is Severity.informational
    assert severity_for("nonsense") is Severity.informational


def test_confidence_mapping():
    assert confidence_score("Confirmed") == 95
    assert confidence_score("Low") == 30
    assert confidence_score("") == 50


def test_owasp_mapping_uses_rule_text():
    assert owasp_category(_alert()) == "A03:2021 Injection"
    assert owasp_category(_alert(name="Cookie Without Secure Flag", description="", reference="")) == "A05:2021 Security Misconfiguration"
    assert owasp_category(_alert(name="Something new", description="", reference="")) == "Unmapped"


def test_hyphenated_rule_names_still_map():
    assert owasp_category(_alert(name="Missing Content-Security-Policy", description="", reference="")) == (
        "A05:2021 Security Misconfiguration"
    )


def test_fingerprint_is_stable_and_ignores_query_string():
    a = _alert()
    b = _alert(url="https://shop.example.com/product?id=99")
    assert fingerprint(a) == fingerprint(b)


def test_fingerprint_differs_by_parameter_and_rule():
    assert fingerprint(_alert()) != fingerprint(_alert(parameter="name"))
    assert fingerprint(_alert()) != fingerprint(_alert(plugin_id="40019"))


def test_redaction_removes_secrets():
    text = (
        "Set-Cookie: session=abc123; HttpOnly\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghij\n"
        "password=hunter2&api_key=sk-live-123\n"
        "card 4111 1111 1111 1111\n"
        "contact customer@example.com"
    )
    cleaned = redact(text)
    for secret in ["abc123", "hunter2", "sk-live-123", "4111 1111 1111 1111", "customer@example.com"]:
        assert secret not in cleaned
    assert "redacted" in cleaned


def test_finding_fields_carry_redacted_evidence():
    fields = to_finding_fields(_alert(evidence="Authorization: Bearer abcdef123456"))
    assert "abcdef123456" not in fields["evidence_text"]
    assert fields["severity"] is Severity.high
    assert fields["owasp_category"] == "A03:2021 Injection"
    assert fields["business_impact"]


def test_redact_truncates_long_text():
    assert len(redact("x" * 10000, limit=100)) == 100
