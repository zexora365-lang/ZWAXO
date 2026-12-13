from zwaxo.core.config import Settings


def test_default_settings() -> None:
    settings = Settings(_env_file=None)

    assert settings.app_name == "ZWAXO API"
    assert settings.app_version == "0.1.0"
    assert settings.environment == "development"
    assert settings.debug is False


def test_environment_variable_overrides(monkeypatch) -> None:
    monkeypatch.setenv("ZWAXO_APP_NAME", "ZWAXO Test API")
    monkeypatch.setenv("ZWAXO_DEBUG", "true")

    settings = Settings(_env_file=None)

    assert settings.app_name == "ZWAXO Test API"
    assert settings.debug is True