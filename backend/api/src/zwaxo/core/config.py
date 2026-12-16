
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

    password_reset_token_expire_minutes: int = Field(
        default=15,
        ge=5,
        le=60,
    )

    login_rate_limit_hmac_secret: SecretStr | None = None
    password_reset_rate_limit_hmac_secret: SecretStr | None = None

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
            required_secrets = {
                "login rate-limit HMAC": self.login_rate_limit_hmac_secret,
                "password-reset rate-limit HMAC": (
                    self.password_reset_rate_limit_hmac_secret
                ),
            }

            for secret_name, secret in required_secrets.items():
                if secret is None or len(secret.get_secret_value()) < 32:
                    raise ValueError(
                        f"A {secret_name} secret of at least "
                        "32 characters is required in production."
                    )

        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
