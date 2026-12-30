"""Provider-agnostic model access.

No provider is bound into the platform. A deployment supplies an OpenAI-compatible
endpoint (base URL, model, key) or nothing at all. With nothing, every AI feature raises
AIUnavailable and the caller falls back to the deterministic template - it never invents
an analysis.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Protocol

import httpx

from app.core.config import get_settings


class AIUnavailable(Exception):
    def __init__(self, reason: str, detail: dict | None = None):
        self.reason = reason
        self.detail = detail or {}
        super().__init__(reason)


class AIProviderError(Exception):
    def __init__(self, message: str, detail: dict | None = None):
        self.detail = detail or {}
        super().__init__(message)


@dataclass(frozen=True)
class Message:
    role: str
    content: str


class Provider(Protocol):
    name: str

    def is_configured(self) -> bool: ...

    def complete(self, messages: list[Message], *, max_tokens: int = 1500) -> str: ...


class OpenAICompatibleProvider:
    """Any endpoint that speaks the OpenAI chat-completions shape."""

    name = "openai-compatible"

    def __init__(self, base_url: str, api_key: str, model: str, timeout: float = 60.0) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.api_key = api_key or ""
        self.model = model or ""
        self.timeout = timeout

    def is_configured(self) -> bool:
        return bool(self.base_url and self.api_key and self.model)

    def complete(self, messages: list[Message], *, max_tokens: int = 1500) -> str:
        if not self.is_configured():
            raise AIUnavailable("not_configured")
        payload = {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "max_tokens": max_tokens,
            "temperature": 0.1,
        }
        try:
            response = httpx.post(
                f"{self.base_url}/chat/completions",
                headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
                content=json.dumps(payload),
                timeout=self.timeout,
            )
        except httpx.HTTPError as exc:
            raise AIUnavailable("unreachable", {"detail": str(exc)}) from exc
        if response.status_code >= 400:
            raise AIProviderError(f"provider returned {response.status_code}", {"body": response.text[:500]})
        try:
            body = response.json()
            return body["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError) as exc:
            raise AIProviderError("provider returned an unexpected body") from exc


def get_provider() -> Provider:
    settings = get_settings()
    provider = OpenAICompatibleProvider(
        base_url=settings.ai_base_url,
        api_key=settings.ai_api_key,
        model=settings.ai_model,
    )
    if not provider.is_configured():
        raise AIUnavailable("not_configured", {"hint": "set ESA_AI_BASE_URL, ESA_AI_API_KEY and ESA_AI_MODEL"})
    return provider


def provider_capability() -> dict:
    settings = get_settings()
    configured = bool(settings.ai_base_url and settings.ai_api_key and settings.ai_model)
    return {
        "provider": "openai-compatible",
        "model": settings.ai_model if configured else "",
        "configured": configured,
        "state": "available" if configured else "unavailable",
        "fallback": "deterministic_template",
        "note": (
            "Model configured; analysis is generated and every item must cite a finding id."
            if configured
            else "No model configured. Analysis falls back to the deterministic template, which writes only from stored finding fields."
        ),
    }
