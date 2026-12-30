"""Unit tests for the scope guard and SSRF defences. No network is used."""
from __future__ import annotations

import pytest

from app.core.errors import ForbiddenNetwork, InvalidScope
from app.security.scope import ScopeEntry, ScopeGuard, is_forbidden_ip, normalize_hostname


def _guard(entries, resolver_ips=("93.184.216.34",), allow_private=False):
    def resolver(hostname, timeout):
        return list(resolver_ips)

    return ScopeGuard(entries, allow_private_targets=allow_private, resolver=resolver)


def test_allowed_hostname_passes():
    guard = _guard([ScopeEntry("shop.example.com")])
    target = guard.validate("https://shop.example.com/cart?x=1")
    assert target.hostname == "shop.example.com"
    assert target.port == 443
    assert target.resolved_ips == ("93.184.216.34",)


def test_hostname_outside_allowlist_rejected():
    guard = _guard([ScopeEntry("shop.example.com")])
    with pytest.raises(InvalidScope) as exc:
        guard.validate("https://evil.example.com/")
    assert exc.value.detail["reason"] == "hostname_not_allowlisted"


def test_subdomain_only_with_explicit_flag():
    guard = _guard([ScopeEntry("example.com")])
    with pytest.raises(InvalidScope):
        guard.validate("https://api.example.com/")
    guard2 = _guard([ScopeEntry("example.com", include_subdomains=True)])
    assert guard2.validate("https://api.example.com/").hostname == "api.example.com"


def test_lookalike_suffix_is_not_a_subdomain():
    guard = _guard([ScopeEntry("example.com", include_subdomains=True)])
    with pytest.raises(InvalidScope):
        guard.validate("https://notexample.com/")


@pytest.mark.parametrize("url", ["file:///etc/passwd", "gopher://shop.example.com/", "ftp://shop.example.com/"])
def test_non_http_schemes_rejected(url):
    guard = _guard([ScopeEntry("shop.example.com")])
    with pytest.raises(InvalidScope) as exc:
        guard.validate(url)
    assert exc.value.detail["reason"] == "scheme_not_allowed"


def test_userinfo_rejected():
    guard = _guard([ScopeEntry("shop.example.com")])
    with pytest.raises(InvalidScope) as exc:
        guard.validate("https://user:pass@shop.example.com/")
    assert exc.value.detail["reason"] == "userinfo_not_allowed"


def test_wildcard_hostname_is_not_a_valid_allowlist_entry():
    with pytest.raises(InvalidScope):
        normalize_hostname("*.example.com")


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.0.0.5", "172.16.4.4", "192.168.1.10", "169.254.169.254", "0.0.0.0", "::1", "fc00::1", "fe80::1"],
)
def test_forbidden_addresses(address):
    assert is_forbidden_ip(address) is True


def test_public_address_is_allowed():
    assert is_forbidden_ip("93.184.216.34") is False


def test_allowlisted_name_pointing_at_loopback_is_blocked():
    guard = _guard([ScopeEntry("internal.example.com")], resolver_ips=("127.0.0.1",))
    with pytest.raises(ForbiddenNetwork) as exc:
        guard.validate("https://internal.example.com/")
    assert exc.value.detail["reason"] == "private_address"


def test_metadata_endpoint_blocked():
    guard = _guard([ScopeEntry("169.254.169.254")], resolver_ips=("169.254.169.254",))
    with pytest.raises(ForbiddenNetwork):
        guard.validate("http://169.254.169.254/latest/meta-data/")


def test_decimal_ip_notation_is_caught_after_resolution():
    """2130706433 resolves to 127.0.0.1; the IP check must run on the resolved address."""
    guard = _guard([ScopeEntry("2130706433")], resolver_ips=("127.0.0.1",))
    with pytest.raises(ForbiddenNetwork):
        guard.validate("http://2130706433/")


def test_dns_failure_fails_closed():
    def broken(hostname, timeout):
        raise OSError("dns timeout")

    guard = ScopeGuard([ScopeEntry("shop.example.com")], resolver=broken)
    with pytest.raises(ForbiddenNetwork) as exc:
        guard.validate("https://shop.example.com/")
    assert exc.value.detail["reason"] == "dns_resolution_failed"


def test_port_pinned_entry_only_matches_that_port():
    guard = _guard([ScopeEntry("shop.example.com", port=8443)])
    with pytest.raises(InvalidScope):
        guard.validate("https://shop.example.com/")
    assert guard.validate("https://shop.example.com:8443/").port == 8443


def test_redirect_outside_scope_is_refused():
    guard = _guard([ScopeEntry("shop.example.com")])
    start = guard.validate("https://shop.example.com/login")
    with pytest.raises(InvalidScope) as exc:
        guard.validate_redirect(start, "https://evil.example.net/phish")
    assert exc.value.detail["reason"] == "redirect_outside_scope"


def test_redirect_inside_scope_is_allowed():
    guard = _guard([ScopeEntry("shop.example.com")])
    start = guard.validate("https://shop.example.com/login")
    nxt = guard.validate_redirect(start, "https://shop.example.com/account")
    assert nxt.hostname == "shop.example.com"


def test_redirect_loop_limit():
    guard = _guard([ScopeEntry("shop.example.com")], )
    start = guard.validate("https://shop.example.com/")
    with pytest.raises(InvalidScope) as exc:
        guard.validate_redirect(start, "https://shop.example.com/", hop=5)
    assert exc.value.detail["reason"] == "too_many_redirects"
