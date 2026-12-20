
import json
from functools import lru_cache
from typing import Any

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _reject_duplicate_json_keys(
    pairs: list[tuple[str, Any]],
) -> dict[str, Any]:
    """Reject duplicate keys in JSON objects."""

    result: dict[str, Any] = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object keys are not allowed.")

        result[key] = value

    return result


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
    google_oauth_client_redirect_pairs: str = ""

    google_oauth_web_client_id: str = ""
    google_oauth_web_client_secret: SecretStr | None = None

    google_oauth_server_client_id: str = ""
    google_oauth_android_client_ids: str = ""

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
        "google_oauth_android_client_ids",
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

    @field_validator(
        "google_oauth_web_client_id",
        "google_oauth_server_client_id",
    )
    @classmethod
    def normalize_google_client_id(cls, value: str) -> str:
        return value.strip()

    @field_validator("google_oauth_client_redirect_pairs")
    @classmethod
    def validate_google_client_redirect_pairs(
        cls,
        value: str,
    ) -> str:
        if not value.strip():
            return ""

        try:
            pairs = json.loads(
                value,
                object_pairs_hook=_reject_duplicate_json_keys,
            )
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            raise ValueError(
                "Google client redirect pairs must be valid JSON "
                "without duplicate object keys."
            ) from exc

        if not isinstance(pairs, dict) or not pairs:
            raise ValueError(
                "Google client redirect pairs must be a non-empty JSON object."
            )

        normalized: dict[str, list[str]] = {}

        for client_id, redirect_uris in pairs.items():
            if (
                not isinstance(client_id, str)
                or not client_id.strip()
                or client_id != client_id.strip()
            ):
                raise ValueError(
                    "Google client IDs in redirect pairs must be "
                    "non-empty and trimmed."
                )

            if not isinstance(redirect_uris, list) or not redirect_uris:
                raise ValueError(
                    "Every Google client must have at least one redirect URI."
                )

            if any(
                not isinstance(uri, str)
                or not uri.strip()
                or uri != uri.strip()
                for uri in redirect_uris
            ):
                raise ValueError(
                    "Google redirect URIs must be non-empty trimmed strings."
                )

            if len(redirect_uris) != len(set(redirect_uris)):
                raise ValueError(
                    "Google client redirect pairs must not contain duplicates."
                )

            normalized[client_id] = redirect_uris

        return json.dumps(
            normalized,
            separators=(",", ":"),
            sort_keys=True,
        )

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

    @property
    def google_oauth_android_client_id_allowlist(
        self,
    ) -> tuple[str, ...]:
        if not self.google_oauth_android_client_ids:
            return ()

        return tuple(self.google_oauth_android_client_ids.split(","))

    @property
    def google_oauth_client_redirect_allowlist(
        self,
    ) -> tuple[tuple[str, str], ...]:
        if not self.google_oauth_client_redirect_pairs:
            return ()

        pairs = json.loads(self.google_oauth_client_redirect_pairs)

        return tuple(
            (client_id, redirect_uri)
            for client_id, redirect_uris in pairs.items()
            for redirect_uri in redirect_uris
        )

    @model_validator(mode="after")
    def validate_google_client_redirect_configuration(self):
        pairs = self.google_oauth_client_redirect_allowlist

        if pairs:
            allowed_clients = set(self.google_oauth_client_id_allowlist)
            allowed_redirects = set(self.google_oauth_redirect_uri_allowlist)

            for client_id, redirect_uri in pairs:
                if client_id not in allowed_clients:
                    raise ValueError(
                        "Google redirect pair references an unapproved client."
                    )

                if redirect_uri not in allowed_redirects:
                    raise ValueError(
                        "Google redirect pair references an unapproved redirect URI."
                    )

        return self

    @model_validator(mode="after")
    def validate_google_web_client_configuration(self):
        web_client_id = self.google_oauth_web_client_id
        web_client_secret = self.google_oauth_web_client_secret

        if bool(web_client_id) != (web_client_secret is not None):
            raise ValueError(
                "Google web client ID and client secret must be configured together."
            )

        if (
            web_client_id
            and web_client_id not in self.google_oauth_client_id_allowlist
        ):
            raise ValueError(
                "Google web client ID must exist in the approved client allowlist."
            )

        if web_client_secret is not None:
            secret_value = web_client_secret.get_secret_value()

            if not secret_value.strip():
                raise ValueError(
                    "Google web client secret must not be empty."
                )

        return self

    @model_validator(mode="after")
    def validate_google_native_client_configuration(self):
        server_client_id = self.google_oauth_server_client_id
        android_client_ids = self.google_oauth_android_client_id_allowlist

        if bool(server_client_id) != bool(android_client_ids):
            raise ValueError(
                "Google native server client ID and Android client IDs "
                "must be configured together."
            )

        if (
            server_client_id
            and server_client_id not in self.google_oauth_client_id_allowlist
        ):
            raise ValueError(
                "Google native server client ID must exist in the "
                "approved client allowlist."
            )

        return self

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
