"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Resolve the repository root from backend/app/core/config.py so relative paths
# work regardless of the current working directory.
PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Runtime settings for the API.

    The SOC_ prefix prevents accidental collisions with unrelated environment
    variables on the host machine.
    """

    app_name: str = "AI SOC Monitor API"
    environment: str = "development"
    debug: bool = False
    host: str = "127.0.0.1"
    port: int = 8000
    database_url: str = "sqlite:///./database/ai_soc_monitor.db"
    bootstrap_admin_secret: str | None = Field(default=None, repr=False)
    max_request_body_bytes: int = 10 * 1024 * 1024

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_prefix="SOC_",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Return one cached settings instance for the process."""

    return Settings()
