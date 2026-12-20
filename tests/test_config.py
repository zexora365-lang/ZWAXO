import pytest
from pydantic import SecretStr, ValidationError
from zwaxo.core.config import Settings

CLIENT_ID = "web-client-id"
ANDROID_CLIENT_ID = "android-client-id"
REDIRECT_URI = "https://example.com/auth/google/callback"
ANDROID_REDIRECT_URI = "com.zwaxo.mobile:/oauth2redirect"
WEB_SECRET = "test-web-client-secret"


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
    assert settings.google_oauth_client_redirect_allowlist == ()
    assert settings.google_oauth_web_client_id == ""
    assert settings.google_oauth_web_client_secret is None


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


def test_google_client_redirect_pairs_are_parsed() -> None:
    settings = Settings(
        _env_file=None,
        google_oauth_client_ids=f"{CLIENT_ID},{ANDROID_CLIENT_ID}",
        google_oauth_redirect_uris=(
            f"{REDIRECT_URI},{ANDROID_REDIRECT_URI}"
        ),
        google_oauth_client_redirect_pairs=(
            '{"web-client-id":["https://example.com/auth/google/callback"],'
            '"android-client-id":["com.zwaxo.mobile:/oauth2redirect"]}'
        ),
    )

    assert set(settings.google_oauth_client_redirect_allowlist) == {
        (CLIENT_ID, REDIRECT_URI),
        (ANDROID_CLIENT_ID, ANDROID_REDIRECT_URI),
    }


@pytest.mark.parametrize(
    "pairs",
    [
        "not-json",
        "[]",
        "{}",
        '{"web-client-id":[]}',
        '{"web-client-id":[""]}',
        (
            '{"web-client-id":["https://example.com/callback",'
            '"https://example.com/callback"]}'
        ),
        (
            '{"web-client-id":["https://example.com/first"],'
            '"web-client-id":["https://example.com/second"]}'
        ),
    ],
)
def test_invalid_google_client_redirect_pairs_are_rejected(
    pairs: str,
) -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            google_oauth_client_redirect_pairs=pairs,
        )


def test_google_redirect_pair_rejects_unapproved_client() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            google_oauth_client_ids=CLIENT_ID,
            google_oauth_redirect_uris=REDIRECT_URI,
            google_oauth_client_redirect_pairs=(
                '{"unapproved-client":["https://example.com/auth/google/callback"]}'
            ),
        )


def test_google_redirect_pair_rejects_unapproved_redirect() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            google_oauth_client_ids=CLIENT_ID,
            google_oauth_redirect_uris=REDIRECT_URI,
            google_oauth_client_redirect_pairs=(
                '{"web-client-id":["https://attacker.example/callback"]}'
            ),
        )


def test_google_redirect_pair_requires_trimmed_client_ids() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            google_oauth_client_redirect_pairs=(
                '{" web-client-id ":["https://example.com/callback"]}'
            ),
        )


def test_valid_google_web_client_configuration() -> None:
    settings = Settings(
        _env_file=None,
        google_oauth_client_ids=f"{CLIENT_ID},{ANDROID_CLIENT_ID}",
        google_oauth_web_client_id=CLIENT_ID,
        google_oauth_web_client_secret=SecretStr(WEB_SECRET),
    )

    assert settings.google_oauth_web_client_id == CLIENT_ID
    assert settings.google_oauth_web_client_secret is not None
    assert settings.google_oauth_web_client_secret.get_secret_value() == WEB_SECRET


def test_google_web_client_secret_is_masked() -> None:
    settings = Settings(
        _env_file=None,
        google_oauth_client_ids=CLIENT_ID,
        google_oauth_web_client_id=CLIENT_ID,
        google_oauth_web_client_secret=SecretStr(WEB_SECRET),
    )

    assert WEB_SECRET not in str(settings.google_oauth_web_client_secret)
    assert WEB_SECRET not in repr(settings.google_oauth_web_client_secret)


def test_google_web_client_id_is_normalized() -> None:
    settings = Settings(
        _env_file=None,
        google_oauth_client_ids=CLIENT_ID,
        google_oauth_web_client_id=f" {CLIENT_ID} ",
        google_oauth_web_client_secret=SecretStr(WEB_SECRET),
    )

    assert settings.google_oauth_web_client_id == CLIENT_ID


def test_google_web_client_id_requires_secret() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            google_oauth_client_ids=CLIENT_ID,
            google_oauth_web_client_id=CLIENT_ID,
        )


def test_google_web_client_secret_requires_client_id() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            google_oauth_web_client_secret=SecretStr(WEB_SECRET),
        )


def test_google_web_client_id_must_be_approved() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            google_oauth_client_ids=ANDROID_CLIENT_ID,
            google_oauth_web_client_id=CLIENT_ID,
            google_oauth_web_client_secret=SecretStr(WEB_SECRET),
        )


def test_google_web_client_secret_must_not_be_empty() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            google_oauth_client_ids=CLIENT_ID,
            google_oauth_web_client_id=CLIENT_ID,
            google_oauth_web_client_secret=SecretStr("   "),
        )


def test_native_google_client_does_not_require_web_secret() -> None:
    settings = Settings(
        _env_file=None,
        google_oauth_client_ids=ANDROID_CLIENT_ID,
    )

    assert settings.google_oauth_web_client_id == ""
    assert settings.google_oauth_web_client_secret is None
