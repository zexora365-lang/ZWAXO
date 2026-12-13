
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


def test_environment_variable_overrides(monkeypatch) -> None:
    monkeypatch.setenv("ZWAXO_APP_NAME", "ZWAXO Test API")
    monkeypatch.setenv("ZWAXO_DEBUG", "true")
    monkeypatch.setenv("ZWAXO_ACCESS_TOKEN_EXPIRE_MINUTES", "45")

    settings = Settings(_env_file=None)

    assert settings.app_name == "ZWAXO Test API"
    assert settings.debug is True
    assert settings.access_token_expire_minutes == 45


@pytest.mark.parametrize("expiration", [0, 1441])
def test_invalid_access_token_expiration_is_rejected(
    expiration: int,
) -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            access_token_expire_minutes=expiration,
        )
