from datetime import UTC, datetime
from uuid import uuid4

import pytest
from zwaxo.core.config import Settings
from zwaxo.identity import google_token_exchange as exchange
from zwaxo.identity.google_login_attempt_service import (
    ConsumedGoogleLoginAttempt,
)
from zwaxo.identity.google_token_exchange import (
    GOOGLE_TOKEN_ENDPOINT,
    GOOGLE_TOKEN_TIMEOUT,
    GoogleTokenExchangeError,
    exchange_google_authorization_code,
)

CLIENT_ID = "android-client-id"
WEB_CLIENT_ID = "web-client-id"
REDIRECT_URI = "com.zwaxo.mobile:/oauth2redirect"
WEB_REDIRECT_URI = "https://example.com/auth/google/callback"
CODE_VERIFIER = "A" * 43
AUTHORIZATION_CODE = "test-authorization-code"
ID_TOKEN = "test-google-id-token"
WEB_SECRET = "test-web-client-secret"
DEFAULT_PAYLOAD = object()


@pytest.fixture
def configured_settings(monkeypatch):
    settings = Settings(
        _env_file=None,
        google_oauth_client_ids=f"{CLIENT_ID},{WEB_CLIENT_ID}",
        google_oauth_redirect_uris=(f"{REDIRECT_URI},{WEB_REDIRECT_URI}"),
        google_oauth_client_redirect_pairs=(
            '{"android-client-id":["com.zwaxo.mobile:/oauth2redirect"],'
            '"web-client-id":["https://example.com/auth/google/callback"]}'
        ),
        google_oauth_web_client_id=WEB_CLIENT_ID,
        google_oauth_web_client_secret=WEB_SECRET,
    )

    monkeypatch.setattr(
        exchange,
        "get_settings",
        lambda: settings,
    )

    return settings


@pytest.fixture
def native_attempt():
    return ConsumedGoogleLoginAttempt(
        attempt_id=uuid4(),
        nonce_hash="a" * 64,
        client_id=CLIENT_ID,
        redirect_uri=REDIRECT_URI,
        consumed_at=datetime.now(UTC),
    )


@pytest.fixture
def web_attempt():
    return ConsumedGoogleLoginAttempt(
        attempt_id=uuid4(),
        nonce_hash="a" * 64,
        client_id=WEB_CLIENT_ID,
        redirect_uri=WEB_REDIRECT_URI,
        consumed_at=datetime.now(UTC),
    )


class FakeResponse:
    def __init__(
        self,
        payload=DEFAULT_PAYLOAD,
        *,
        status_code=200,
        content_type="application/json",
    ):
        self.payload = {"id_token": ID_TOKEN} if payload is DEFAULT_PAYLOAD else payload
        self.status_code = status_code
        self.headers = {"Content-Type": content_type}

    def json(self):
        return self.payload


def mock_successful_exchange(monkeypatch, response=None):
    calls = {}

    def fake_post(url, **kwargs):
        calls["url"] = url
        calls.update(kwargs)

        return response or FakeResponse()

    monkeypatch.setattr(exchange.requests, "post", fake_post)

    return calls


def test_native_exchange_uses_pkce_without_client_secret(
    configured_settings,
    native_attempt,
    monkeypatch,
):
    calls = mock_successful_exchange(monkeypatch)

    result = exchange_google_authorization_code(
        AUTHORIZATION_CODE,
        attempt=native_attempt,
        code_verifier=CODE_VERIFIER,
    )

    assert result.id_token == ID_TOKEN
    assert calls["url"] == GOOGLE_TOKEN_ENDPOINT
    assert calls["data"] == {
        "grant_type": "authorization_code",
        "code": AUTHORIZATION_CODE,
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": CODE_VERIFIER,
    }
    assert "client_secret" not in calls["data"]


def test_web_exchange_includes_backend_client_secret(
    configured_settings,
    web_attempt,
    monkeypatch,
):
    calls = mock_successful_exchange(monkeypatch)

    result = exchange_google_authorization_code(
        AUTHORIZATION_CODE,
        attempt=web_attempt,
        code_verifier=CODE_VERIFIER,
    )

    assert result.id_token == ID_TOKEN
    assert calls["data"]["client_id"] == WEB_CLIENT_ID
    assert calls["data"]["client_secret"] == WEB_SECRET
    assert calls["data"]["code_verifier"] == CODE_VERIFIER


def test_exchange_uses_strict_network_options(
    configured_settings,
    native_attempt,
    monkeypatch,
):
    calls = mock_successful_exchange(monkeypatch)

    exchange_google_authorization_code(
        AUTHORIZATION_CODE,
        attempt=native_attempt,
        code_verifier=CODE_VERIFIER,
    )

    assert calls["timeout"] == GOOGLE_TOKEN_TIMEOUT
    assert calls["allow_redirects"] is False
    assert calls["headers"] == {"Accept": "application/json"}


@pytest.mark.parametrize(
    "authorization_code",
    [
        "",
        " ",
        None,
        123,
        "x" * 4097,
    ],
)
def test_exchange_rejects_invalid_authorization_code(
    configured_settings,
    native_attempt,
    authorization_code,
):
    with pytest.raises(GoogleTokenExchangeError):
        exchange_google_authorization_code(
            authorization_code,
            attempt=native_attempt,
            code_verifier=CODE_VERIFIER,
        )


@pytest.mark.parametrize(
    "verifier",
    [
        "",
        "short",
        "invalid verifier",
        "x" * 129,
        None,
    ],
)
def test_exchange_rejects_invalid_pkce_verifier(
    configured_settings,
    native_attempt,
    verifier,
):
    with pytest.raises(GoogleTokenExchangeError):
        exchange_google_authorization_code(
            AUTHORIZATION_CODE,
            attempt=native_attempt,
            code_verifier=verifier,
        )


def test_exchange_rejects_unapproved_client_redirect_pair(
    configured_settings,
    native_attempt,
):
    invalid_attempt = ConsumedGoogleLoginAttempt(
        attempt_id=native_attempt.attempt_id,
        nonce_hash=native_attempt.nonce_hash,
        client_id=CLIENT_ID,
        redirect_uri="https://attacker.example/callback",
        consumed_at=native_attempt.consumed_at,
    )

    with pytest.raises(GoogleTokenExchangeError):
        exchange_google_authorization_code(
            AUTHORIZATION_CODE,
            attempt=invalid_attempt,
            code_verifier=CODE_VERIFIER,
        )


def test_exchange_rejects_missing_web_secret(
    monkeypatch,
    web_attempt,
):
    settings = Settings(
        _env_file=None,
        google_oauth_client_ids=WEB_CLIENT_ID,
        google_oauth_redirect_uris=WEB_REDIRECT_URI,
        google_oauth_client_redirect_pairs=(
            '{"web-client-id":["https://example.com/auth/google/callback"]}'
        ),
    )

    monkeypatch.setattr(
        exchange,
        "get_settings",
        lambda: settings,
    )

    with pytest.raises(GoogleTokenExchangeError):
        exchange_google_authorization_code(
            AUTHORIZATION_CODE,
            attempt=web_attempt,
            code_verifier=CODE_VERIFIER,
        )


def test_exchange_rejects_non_success_status(
    configured_settings,
    native_attempt,
    monkeypatch,
):
    mock_successful_exchange(
        monkeypatch,
        FakeResponse(
            {"error": "invalid_grant"},
            status_code=400,
        ),
    )

    with pytest.raises(GoogleTokenExchangeError):
        exchange_google_authorization_code(
            AUTHORIZATION_CODE,
            attempt=native_attempt,
            code_verifier=CODE_VERIFIER,
        )


def test_exchange_rejects_non_json_response(
    configured_settings,
    native_attempt,
    monkeypatch,
):
    mock_successful_exchange(
        monkeypatch,
        FakeResponse(content_type="text/html"),
    )

    with pytest.raises(GoogleTokenExchangeError):
        exchange_google_authorization_code(
            AUTHORIZATION_CODE,
            attempt=native_attempt,
            code_verifier=CODE_VERIFIER,
        )


def test_exchange_rejects_malformed_json(
    configured_settings,
    native_attempt,
    monkeypatch,
):
    class InvalidJsonResponse(FakeResponse):
        def json(self):
            raise ValueError("private response detail")

    mock_successful_exchange(
        monkeypatch,
        InvalidJsonResponse(),
    )

    with pytest.raises(
        GoogleTokenExchangeError,
        match="Google authorization-code exchange failed.",
    ):
        exchange_google_authorization_code(
            AUTHORIZATION_CODE,
            attempt=native_attempt,
            code_verifier=CODE_VERIFIER,
        )


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        "invalid",
        {},
        {"id_token": ""},
        {"id_token": " "},
        {"id_token": None},
        {"id_token": 123},
        {"id_token": "x" * 16385},
    ],
)
def test_exchange_rejects_invalid_token_response(
    configured_settings,
    native_attempt,
    monkeypatch,
    payload,
):
    mock_successful_exchange(
        monkeypatch,
        FakeResponse(payload),
    )

    with pytest.raises(GoogleTokenExchangeError):
        exchange_google_authorization_code(
            AUTHORIZATION_CODE,
            attempt=native_attempt,
            code_verifier=CODE_VERIFIER,
        )


def test_exchange_rejects_network_errors(
    configured_settings,
    native_attempt,
    monkeypatch,
):
    def fake_post(url, **kwargs):
        raise exchange.requests.Timeout("private network detail")

    monkeypatch.setattr(exchange.requests, "post", fake_post)

    with pytest.raises(
        GoogleTokenExchangeError,
        match="Google authorization-code exchange failed.",
    ):
        exchange_google_authorization_code(
            AUTHORIZATION_CODE,
            attempt=native_attempt,
            code_verifier=CODE_VERIFIER,
        )


def test_exchange_does_not_expose_response_details_in_error(
    configured_settings,
    native_attempt,
    monkeypatch,
):
    mock_successful_exchange(
        monkeypatch,
        FakeResponse(
            {"error": "private-google-error-description"},
            status_code=400,
        ),
    )

    with pytest.raises(GoogleTokenExchangeError) as error:
        exchange_google_authorization_code(
            AUTHORIZATION_CODE,
            attempt=native_attempt,
            code_verifier=CODE_VERIFIER,
        )

    assert "private-google-error-description" not in str(error.value)
