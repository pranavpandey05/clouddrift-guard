"""Application configuration loaded from environment variables."""

import os
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for CloudDrift Guard."""

    app_name: str = "CloudDrift Guard"
    database_url: str = (
        "sqlite:////tmp/clouddrift.db"
        if os.environ.get("VERCEL")
        else "sqlite:///./clouddrift.db"
    )
    localstack_endpoint: str = "http://localhost:4566"
    aws_default_region: str = "us-east-1"
    default_webapp_url: str = "http://localhost:8001"
    default_bucket_name: str = "company-backups-dev"
    default_role_name: str = "dev-backup-role"
    request_timeout_seconds: float = 10.0

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()


settings = get_settings()
