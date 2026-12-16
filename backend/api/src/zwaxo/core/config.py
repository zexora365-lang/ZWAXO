
from functools import lru_cache

from pydantic import Field, SecretStr, model_validator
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

    login_rate_limit_hmac_secret: SecretStr | None = None

    model_config = SettingsConfigDict(
        env_file="backend/api/.env",
        env_file_encoding="utf-8",
        env_prefix="ZWAXO_",
        case_sensitive=False,
        extra="ignore",
    )

    @model_validator(mode="after")
    def validate_production_security(self):
        if self.environment.lower() == "production":
            secret = self.login_rate_limit_hmac_secret

            if secret is None or len(secret.get_secret_value()) < 32:
                raise ValueError(
                    "A login rate-limit HMAC secret of at least "
                    "32 characters is required in production."
                )

        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
