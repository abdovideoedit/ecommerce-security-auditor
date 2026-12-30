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
    # AI analysis (Release 0.3). Empty means the deterministic template is used.
    ai_base_url: str = ""
    ai_api_key: str = ""
    ai_model: str = ""
    worker_enabled: bool = True
    worker_poll_seconds: float = 5.0

    @property
    def sqlalchemy_url(self) -> str:
        """Normalise the URL a host injects.

        Render and Heroku hand out postgres:// or postgresql:// with no driver, which
        SQLAlchemy reads as psycopg2. We ship psycopg 3, so the scheme is rewritten.
        """
        url = self.database_url.strip()
        if url.startswith("postgres://"):
            url = "postgresql+psycopg://" + url[len("postgres://"):]
        elif url.startswith("postgresql://"):
            url = "postgresql+psycopg://" + url[len("postgresql://"):]
        return url

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in {"production", "prod"}


@lru_cache
def get_settings() -> Settings:
    return Settings()
