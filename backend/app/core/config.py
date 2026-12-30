"""Application settings, loaded from environment variables only."""
from functools import lru_cache
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="ESA_", extra="ignore")

    app_name: str = "E-Commerce Security Auditor Pro Max"
    environment: str = Field(default="development")
    secret_key: str = Field(default="dev-only-change-me")
    access_token_ttl_minutes: int = 720
    database_url: str = "sqlite:///./esa.db"
    data_dir: str = "./data"
    cors_origins: List[str] = ["http://localhost:3000"]
    # Scope guard
    dns_timeout_seconds: float = 3.0
    allow_private_targets: bool = False  # only ever true for the local isolated lab
    max_redirect_hops: int = 5
    # Scanner backend (OWASP ZAP). Empty means "not configured".
    zap_api_url: str = ""
    zap_api_key: str = ""

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in {"production", "prod"}


@lru_cache
def get_settings() -> Settings:
    return Settings()
