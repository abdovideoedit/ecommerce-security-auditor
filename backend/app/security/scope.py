"""Authorization scope enforcement and SSRF protection.

Every outbound connection the platform will ever make goes through this module.
Nothing here performs a network request except DNS resolution, which is required
to stop hostnames that point at internal addresses.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import threading
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence
from urllib.parse import urlsplit

from app.core.errors import ForbiddenNetwork, InvalidScope

HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.?$")
ALLOWED_SCHEMES = ("http", "https")

Resolver = Callable[[str, int], list[str]]


def default_resolver(hostname: str, timeout: float) -> list[str]:
    """Resolve A/AAAA records with a hard timeout. Raises OSError on failure."""
    result: list[str] = []
    error: list[BaseException] = []

    def _work() -> None:
        try:
            infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
            for info in infos:
                addr = info[4][0]
                if addr not in result:
                    result.append(addr)
        except BaseException as exc:  # noqa: BLE001 - re-raised below
            error.append(exc)

    thread = threading.Thread(target=_work, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise OSError("dns timeout")
    if error:
        raise OSError(str(error[0]))
    if not result:
        raise OSError("no records")
    return result


def normalize_hostname(raw: str) -> str:
    host = (raw or "").strip().lower().rstrip(".")
    if not host:
        raise InvalidScope({"reason": "empty_hostname"})
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidScope({"reason": "invalid_hostname", "detail": str(exc)}) from exc
    if not HOSTNAME_RE.match(host):
        raise InvalidScope({"reason": "invalid_hostname", "hostname": host})
    return host


def is_forbidden_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


@dataclass(frozen=True)
class ScopeEntry:
    hostname: str
    include_subdomains: bool = False
    port: int | None = None


@dataclass(frozen=True)
class ValidatedTarget:
    url: str
    scheme: str
    hostname: str
    port: int
    matched_scope: str
    resolved_ips: tuple[str, ...] = field(default_factory=tuple)


class ScopeGuard:
    def __init__(
        self,
        entries: Iterable[ScopeEntry],
        *,
        allow_private_targets: bool = False,
        dns_timeout: float = 3.0,
        resolver: Resolver | None = None,
        max_redirect_hops: int = 5,
    ) -> None:
        self.entries: tuple[ScopeEntry, ...] = tuple(entries)
        self.allow_private_targets = allow_private_targets
        self.dns_timeout = dns_timeout
        self.resolver: Resolver = resolver or default_resolver
        self.max_redirect_hops = max_redirect_hops

    # -- matching ---------------------------------------------------------
    def _match(self, hostname: str, port: int) -> ScopeEntry | None:
        for entry in self.entries:
            if entry.port is not None and entry.port != port:
                continue
            if hostname == entry.hostname:
                return entry
            if entry.include_subdomains and hostname.endswith("." + entry.hostname):
                return entry
        return None

    # -- validation -------------------------------------------------------
    def validate(self, url: str, *, resolve: bool = True) -> ValidatedTarget:
        if not url or len(url) > 2000:
            raise InvalidScope({"reason": "url_length"})
        parts = urlsplit(url.strip())
        scheme = parts.scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            raise InvalidScope({"reason": "scheme_not_allowed", "scheme": scheme or "none"})
        if parts.username or parts.password:
            raise InvalidScope({"reason": "userinfo_not_allowed"})
        if not parts.hostname:
            raise InvalidScope({"reason": "missing_hostname"})

        hostname = normalize_hostname(parts.hostname)
        try:
            port = parts.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise InvalidScope({"reason": "invalid_port"}) from exc

        entry = self._match(hostname, port)
        if entry is None:
            raise InvalidScope({"reason": "hostname_not_allowlisted", "hostname": hostname})

        resolved: tuple[str, ...] = ()
        if resolve:
            literal = None
            try:
                literal = ipaddress.ip_address(hostname)
            except ValueError:
                literal = None
            if literal is not None:
                ips = [str(literal)]
            else:
                try:
                    ips = self.resolver(hostname, self.dns_timeout)
                except OSError as exc:
                    raise ForbiddenNetwork({"reason": "dns_resolution_failed", "hostname": hostname, "detail": str(exc)}) from exc
            if not self.allow_private_targets:
                blocked = [ip for ip in ips if is_forbidden_ip(ip)]
                if blocked:
                    raise ForbiddenNetwork({"reason": "private_address", "hostname": hostname, "addresses": blocked})
            resolved = tuple(ips)

        return ValidatedTarget(
            url=url.strip(),
            scheme=scheme,
            hostname=hostname,
            port=port,
            matched_scope=entry.hostname,
            resolved_ips=resolved,
        )

    def validate_redirect(self, current: ValidatedTarget, location: str, *, hop: int = 0) -> ValidatedTarget:
        """A redirect target must pass the same checks as the original target."""
        if hop >= self.max_redirect_hops:
            raise InvalidScope({"reason": "too_many_redirects", "hops": hop})
        try:
            return self.validate(location)
        except (InvalidScope, ForbiddenNetwork) as exc:
            detail = {"reason": "redirect_outside_scope", "from": current.url, "to": location, "cause": exc.code}
            raise InvalidScope(detail) from exc

    def hostnames(self) -> Sequence[str]:
        return tuple(entry.hostname for entry in self.entries)
