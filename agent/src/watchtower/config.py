"""Typed runtime configuration loaded from environment variables and .env."""

from functools import lru_cache
from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings with secret masking for logs and tracebacks."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # AI models (Google AI Studio free tier by default)
    gemini_api_key: SecretStr = SecretStr("")
    gemini_primary_model: str = "gemini-4-hydrogen"
    gemini_triage_model: str = "gemini-3.5-flash-lite"

    # GitHub target repository & token
    github_token: SecretStr = SecretStr("")
    github_target_repo: str = "prabhattopi/watchtower-demo-target"

    # Cryptographic secret for HMAC-SHA256 human approval tokens (Phase 4)
    approval_secret: SecretStr = SecretStr("")

    # Optional Neon Postgres connection URL (Phase 5)
    database_url: SecretStr = SecretStr("")

    # Server & CORS settings
    watchtower_env: Literal["development", "production", "test"] = "development"
    frontend_origin: str = "http://localhost:3000"
    watchtower_port: int = 8000

    # HTTP timeout for registry and GitHub calls (seconds)
    http_timeout_seconds: float = 10.0


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()