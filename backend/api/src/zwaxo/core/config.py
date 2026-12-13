
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "ZWAXO API"
    app_version: str = "0.1.0"
    environment: str = "development"
    debug: bool = False
    database_url: str = "postgresql+psycopg://localhost/zwaxo"

    access_token_expire_minutes: int = Field(
        default=30,
        ge=1,
        le=1440,
    )

    model_config = SettingsConfigDict(
        env_file="backend/api/.env",
        env_file_encoding="utf-8",
        env_prefix="ZWAXO_",
        case_sensitive=False,
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
