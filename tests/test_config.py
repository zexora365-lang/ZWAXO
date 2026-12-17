
import pytest
from pydantic import ValidationError
from zwaxo.core.config import Settings


def test_default_settings() -> None:
    settings = Settings(_env_file=None)

    assert settings.app_name == "ZWAXO API"
    assert settings.app_version == "0.1.0"
    assert settings.environment == "development"
    assert settings.debug is False
    assert settings.access_token_expire_minutes == 30
    assert settings.password_reset_token_expire_minutes == 15
    assert settings.google_oauth_client_ids == ""
    assert settings.google_oauth_client_id_allowlist == ()


def test_environment_variable_overrides(monkeypatch) -> None:
    monkeypatch.setenv("ZWAXO_APP_NAME", "ZWAXO Test API")
    monkeypatch.setenv("ZWAXO_DEBUG", "true")
    monkeypatch.setenv("ZWAXO_ACCESS_TOKEN_EXPIRE_MINUTES", "45")
    monkeypatch.setenv("ZWAXO_PASSWORD_RESET_TOKEN_EXPIRE_MINUTES", "20")
    monkeypatch.setenv(
        "ZWAXO_GOOGLE_OAUTH_CLIENT_IDS",
        "web-client-id,android-client-id",
    )

    settings = Settings(_env_file=None)

    assert settings.app_name == "ZWAXO Test API"
    assert settings.debug is True
    assert settings.access_token_expire_minutes == 45
    assert settings.password_reset_token_expire_minutes == 20
    assert settings.google_oauth_client_id_allowlist == (
        "web-client-id",
        "android-client-id",
    )


@pytest.mark.parametrize("expiration", [0, 1441])
def test_invalid_access_token_expiration_is_rejected(
    expiration: int,
) -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            access_token_expire_minutes=expiration,
        )


@pytest.mark.parametrize("expiration", [4, 61])
def test_invalid_password_reset_token_expiration_is_rejected(
    expiration: int,
) -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            password_reset_token_expire_minutes=expiration,
        )


def test_google_client_ids_are_normalized() -> None:
    settings = Settings(
        _env_file=None,
        google_oauth_client_ids=" web-client-id , android-client-id ",
    )

    assert settings.google_oauth_client_id_allowlist == (
        "web-client-id",
        "android-client-id",
    )


@pytest.mark.parametrize(
    "client_ids",
    [
        "web-client-id,,android-client-id",
        "web-client-id, ",
        "web-client-id,web-client-id",
    ],
)
def test_invalid_google_client_id_list_is_rejected(
    client_ids: str,
) -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            google_oauth_client_ids=client_ids,
        )
