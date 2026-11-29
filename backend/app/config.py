"""Application configuration loaded from environment variables / .env."""

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"


class Settings(BaseSettings):
    """Runtime settings for eSIMGuard (similar to Spring Boot @ConfigurationProperties)."""

    gemini_api_key: str = ""
    esimguard_model: str = "gemini-3.5-flash-lite"
    esimguard_offline_mode: bool = False
    esimguard_quarantine_threshold: int = 65
    esimguard_stepup_threshold: int = 35

    model_config = SettingsConfigDict(
        env_file=str(_ENV_PATH),
        env_file_encoding="utf-8",
        extra="ignore",
    )


def get_settings() -> Settings:
    """Return fresh settings instance so .env edits take effect without restarting."""
    return Settings()
