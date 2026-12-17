
from functools import lru_cache

from pydantic import Field, SecretStr, field_validator, model_validator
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

    google_login_attempt_expire_seconds: int = Field(
        default=300,
        ge=60,
        le=600,
    )

    google_oauth_client_ids: str = ""
    google_oauth_redirect_uris: str = ""

    login_rate_limit_hmac_secret: SecretStr | None = None
    password_reset_rate_limit_hmac_secret: SecretStr | None = None

    model_config = SettingsConfigDict(
        env_file="backend/api/.env",
        env_file_encoding="utf-8",
        env_prefix="ZWAXO_",
        case_sensitive=False,
        extra="ignore",
    )

    @field_validator(
        "google_oauth_client_ids",
        "google_oauth_redirect_uris",
    )
    @classmethod
    def validate_google_allowlists(cls, value: str) -> str:
        if not value.strip():
            return ""

        entries = [item.strip() for item in value.split(",")]

        if any(not item for item in entries):
            raise ValueError(
                "Google allowlists must not contain empty entries."
            )

        if len(entries) != len(set(entries)):
            raise ValueError(
                "Google allowlists must not contain duplicates."
            )

        return ",".join(entries)

    @property
    def google_oauth_client_id_allowlist(self) -> tuple[str, ...]:
        if not self.google_oauth_client_ids:
            return ()

        return tuple(self.google_oauth_client_ids.split(","))

    @property
    def google_oauth_redirect_uri_allowlist(self) -> tuple[str, ...]:
        if not self.google_oauth_redirect_uris:
            return ()

        return tuple(self.google_oauth_redirect_uris.split(","))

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
