"""OWASP ZAP adapter.

Talks to a running ZAP instance over its JSON API. It never assumes a scan
succeeded: every call checks the HTTP status and the API's own error field, and a
missing or unreachable ZAP raises ScannerUnavailable so the caller can record that
honestly instead of producing an empty "clean" report.
"""
from __future__ import annotations

import httpx

from app.scanners.base import RawAlert, ScannerError, ScannerUnavailable

PASSIVE_POLICY = "passive"


class ZapAdapter:
    name = "owasp-zap"

    def __init__(self, api_url: str, api_key: str = "", timeout: float = 20.0) -> None:
        self.api_url = (api_url or "").rstrip("/")
        self.api_key = api_key or ""
        self.timeout = timeout

    # -- plumbing ---------------------------------------------------------
    def is_configured(self) -> bool:
        return bool(self.api_url)

    def _get(self, path: str, params: dict | None = None) -> dict:
        if not self.is_configured():
            raise ScannerUnavailable("not_configured", {"hint": "ESA_ZAP_API_URL is empty"})
        query = dict(params or {})
        if self.api_key:
            query["apikey"] = self.api_key
        url = f"{self.api_url}{path}"
        try:
            response = httpx.get(url, params=query, timeout=self.timeout)
        except httpx.HTTPError as exc:
            raise ScannerUnavailable("unreachable", {"url": url, "detail": str(exc)}) from exc
        if response.status_code >= 400:
            raise ScannerError(f"ZAP returned {response.status_code}", {"url": url})
        try:
            payload = response.json()
        except ValueError as exc:
            raise ScannerError("ZAP returned a non-JSON body", {"url": url}) from exc
        if isinstance(payload, dict) and payload.get("code") and payload.get("message"):
            raise ScannerError(f"ZAP API error: {payload['message']}", {"url": url, "code": payload["code"]})
        return payload

    # -- API surface ------------------------------------------------------
    def version(self) -> str:
        payload = self._get("/JSON/core/view/version/")
        version = str(payload.get("version", "")).strip()
        if not version:
            raise ScannerError("ZAP did not report a version")
        return version

    def start_passive_scan(self, target_url: str) -> str:
        """Seed the site tree with a spider, which is what feeds the passive rules.

        Active scanning is deliberately not reachable from this adapter: it needs a
        separate authorization record, a scope review and an explicit approval that
        Release 0.2 does not implement.
        """
        payload = self._get("/JSON/spider/action/scan/", {"url": target_url, "recurse": "true"})
        scan_id = str(payload.get("scan", "")).strip()
        if not scan_id:
            raise ScannerError("ZAP did not return a spider scan id")
        return scan_id

    def scan_status(self, scan_id: str) -> int:
        payload = self._get("/JSON/spider/view/status/", {"scanId": scan_id})
        try:
            return int(payload.get("status", 0))
        except (TypeError, ValueError) as exc:
            raise ScannerError("ZAP returned a non-numeric status") from exc

    def stop(self, scan_id: str) -> None:
        self._get("/JSON/spider/action/stop/", {"scanId": scan_id})

    def fetch_alerts(self, target_url: str) -> list[RawAlert]:
        payload = self._get("/JSON/core/view/alerts/", {"baseurl": target_url, "start": "0", "count": "5000"})
        alerts = payload.get("alerts")
        if not isinstance(alerts, list):
            raise ScannerError("ZAP returned no alerts array")
        out: list[RawAlert] = []
        for item in alerts:
            if not isinstance(item, dict):
                continue
            out.append(
                RawAlert(
                    rule_id=str(item.get("alertRef") or item.get("pluginId") or ""),
                    name=str(item.get("alert") or item.get("name") or "Unnamed alert"),
                    risk=str(item.get("risk") or ""),
                    confidence=str(item.get("confidence") or ""),
                    url=str(item.get("url") or ""),
                    method=str(item.get("method") or "GET"),
                    parameter=str(item.get("param") or ""),
                    evidence=str(item.get("evidence") or ""),
                    description=str(item.get("description") or ""),
                    solution=str(item.get("solution") or ""),
                    reference=str(item.get("reference") or ""),
                    cwe_id=str(item.get("cweid") or ""),
                    plugin_id=str(item.get("pluginId") or ""),
                )
            )
        return out
