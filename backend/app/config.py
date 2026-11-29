"""Application configuration loaded from environment variables / .env."""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for eSIMGuard (similar to Spring Boot @ConfigurationProperties)."""

    gemini_api_key: str = ""
    esimguard_model: str = "gemini-4-hydrogen"
    esimguard_offline_mode: bool = False
    esimguard_quarantine_threshold: int = 65
    esimguard_stepup_threshold: int = 35

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
