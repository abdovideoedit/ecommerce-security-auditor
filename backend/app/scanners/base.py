"""Scanner adapter contract. Adapters report unavailability; they never fake results."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


class ScannerUnavailable(Exception):
    """Raised when no scanner backend is configured or reachable.

    This is a first-class outcome: the API stores it on the scan job as
    error_code=scanner_unavailable and the UI shows it. Nothing is invented.
    """

    def __init__(self, reason: str, detail: dict | None = None):
        self.reason = reason
        self.detail = detail or {}
        super().__init__(reason)


class ScannerError(Exception):
    def __init__(self, message: str, detail: dict | None = None):
        self.detail = detail or {}
        super().__init__(message)


@dataclass(frozen=True)
class RawAlert:
    """One alert exactly as the scanner reported it, before normalisation."""

    rule_id: str
    name: str
    risk: str
    confidence: str
    url: str
    method: str
    parameter: str
    evidence: str
    description: str
    solution: str
    reference: str
    cwe_id: str
    plugin_id: str


@dataclass
class ScanOutcome:
    scanner: str
    scanner_version: str
    alerts: list[RawAlert] = field(default_factory=list)
    stats: dict = field(default_factory=dict)


class ScannerAdapter(Protocol):
    name: str

    def is_configured(self) -> bool: ...

    def version(self) -> str: ...

    def start_passive_scan(self, target_url: str) -> str: ...

    def scan_status(self, scan_id: str) -> int: ...

    def fetch_alerts(self, target_url: str) -> list[RawAlert]: ...

    def stop(self, scan_id: str) -> None: ...
