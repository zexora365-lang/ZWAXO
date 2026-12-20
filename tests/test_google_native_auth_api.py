
import hashlib
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.config import get_settings
from zwaxo.core.main import app
from zwaxo.database.dependencies import get_db
from zwaxo.database.models import (
    Base,
    GoogleNativeLoginAttempt,
    LoginRateLimitBucket,
)
from zwaxo.identity.account_provisioning import (
    ExternalIdentityData,
    provision_account,
)
from zwaxo.identity.login_rate_limiter import (
    GOOGLE_NATIVE_COMPLETE_ATTEMPT_LIMIT,
    GOOGLE_NATIVE_START_ATTEMPT_LIMIT,
    consume_google_login_rate_limit,
)

SERVER_CLIENT_ID = "zwaxo-test-client"
ANDROID_CLIENT_ID = "zwaxo-test-android-client"
TEST_ID_TOKEN = "test-google-native-id-token"


@pytest.fixture
def google_native_environment(monkeypatch):
    monkeypatch.setenv(
        "ZWAXO_LOGIN_RATE_LIMIT_HMAC_SECRET",
        "test-login-rate-limit-secret-32-characters-minimum",
    )
    monkeypatch.setenv(
        "ZWAXO_GOOGLE_OAUTH_CLIENT_IDS",
        SERVER_CLIENT_ID,
    )
    monkeypatch.setenv(
        "ZWAXO_GOOGLE_OAUTH_SERVER_CLIENT_ID",
        SERVER_CLIENT_ID,
    )
    monkeypatch.setenv(
        "ZWAXO_GOOGLE_OAUTH_ANDROID_CLIENT_IDS",
        ANDROID_CLIENT_ID,
    )

    get_settings.cache_clear()

    yield

    get_settings.cache_clear()


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(bind=engine)

    session_factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    with session_factory() as session:
        yield session

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def api_client(db_session, google_native_environment):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(get_db, None)


def google_native_complete_payload(**overrides):
    payload = {
        "id_token": TEST_ID_TOKEN,
        "state": "A" * 43,
        "device_name": "ZWAXO Android Test",
    }
    payload.update(overrides)
    return payload


def google_identity():
    return ExternalIdentityData(
        provider="google",
        issuer="https://accounts.google.com",
        subject="google-native-test-subject",
        email="google-native-test@example.com",
        email_verified=True,
    )


def create_linked_google_user(db_session):
    return provision_account(
        db_session,
        username="google_native_test_user",
        email="google-native-test@example.com",
        display_name="Google Native Test User",
        external_identity=google_identity(),
    )


def test_google_native_start_creates_attempt(
    api_client,
    db_session,
):
    response = api_client.post(
        "/v1/auth/google/native/start",
        json={},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["attempt_id"]
    assert data["state"]
    assert data["nonce"]
    assert data["expires_at"]

    stored = db_session.get(
        GoogleNativeLoginAttempt,
        UUID(data["attempt_id"]),
    )

    assert stored is not None

    assert stored.state_hash == hashlib.sha256(
        data["state"].encode()
    ).hexdigest()

    assert stored.nonce_hash == hashlib.sha256(
        data["nonce"].encode()
    ).hexdigest()

    assert stored.state_hash != data["state"]
    assert stored.nonce_hash != data["nonce"]


def test_google_native_start_rejects_unexpected_fields(api_client):
    response = api_client.post(
        "/v1/auth/google/native/start",
        json={"unexpected_secret": "must-not-be-accepted"},
    )

    assert response.status_code == 422
    assert "must-not-be-accepted" not in response.text


def test_google_native_start_rejects_missing_configuration(
    api_client,
    monkeypatch,
):
    monkeypatch.setenv(
        "ZWAXO_GOOGLE_OAUTH_SERVER_CLIENT_ID",
        "",
    )
    monkeypatch.setenv(
        "ZWAXO_GOOGLE_OAUTH_ANDROID_CLIENT_IDS",
        "",
    )
    get_settings.cache_clear()

    response = api_client.post(
        "/v1/auth/google/native/start",
        json={},
    )

    assert response.status_code == 503


def test_google_native_complete_rejects_unknown_state(api_client):
    response = api_client.post(
        "/v1/auth/google/native/complete",
        json=google_native_complete_payload(),
    )

    assert response.status_code == 401


def test_google_native_complete_success(
    api_client,
    db_session,
    monkeypatch,
):
    user = create_linked_google_user(db_session)

    def fake_authenticate(
        db,
        *,
        id_token,
        state,
        device_name=None,
        ip_address=None,
    ):
        assert db is db_session
        assert id_token == TEST_ID_TOKEN
        assert state == "A" * 43
        assert device_name == "ZWAXO Android Test"
        assert ip_address == "testclient"

        return user, "test-native-access-token", 1800

    monkeypatch.setattr(
        "zwaxo.core.main.authenticate_google_native_login",
        fake_authenticate,
    )

    response = api_client.post(
        "/v1/auth/google/native/complete",
        json=google_native_complete_payload(),
    )

    assert response.status_code == 200

    token_data = response.json()

    assert token_data["access_token"] == "test-native-access-token"
    assert token_data["token_type"].lower() == "bearer"
    assert token_data["expires_in"] == 1800
    assert token_data["user"]["id"] == str(user.id)


def test_google_native_complete_rejects_invalid_token_length(
    api_client,
):
    response = api_client.post(
        "/v1/auth/google/native/complete",
        json=google_native_complete_payload(id_token=""),
    )

    assert response.status_code == 422


def test_google_native_complete_rejects_unexpected_fields(
    api_client,
):
    response = api_client.post(
        "/v1/auth/google/native/complete",
        json=google_native_complete_payload(
            unexpected_secret="private-value",
        ),
    )

    assert response.status_code == 422
    assert "private-value" not in response.text


def test_google_native_complete_validation_does_not_expose_token(
    api_client,
):
    secret_value = "sensitive-native-google-id-token"

    response = api_client.post(
        "/v1/auth/google/native/complete",
        json=google_native_complete_payload(
            id_token=secret_value,
            state="invalid-state",
            unexpected_field="private-value",
        ),
    )

    assert response.status_code == 422
    assert secret_value not in response.text
    assert "private-value" not in response.text


def test_google_native_start_rate_limit_returns_429(
    api_client,
    db_session,
):
    for _ in range(GOOGLE_NATIVE_START_ATTEMPT_LIMIT):
        consume_google_login_rate_limit(
            db_session,
            scope="google_native_start",
            ip_address="testclient",
        )

    response = api_client.post(
        "/v1/auth/google/native/start",
        json={},
    )

    assert response.status_code == 429
    assert "Retry-After" in response.headers


def test_blocked_google_native_start_does_not_increment_counter(
    api_client,
    db_session,
):
    for _ in range(GOOGLE_NATIVE_START_ATTEMPT_LIMIT):
        consume_google_login_rate_limit(
            db_session,
            scope="google_native_start",
            ip_address="testclient",
        )

    before = db_session.scalar(
        select(LoginRateLimitBucket.attempts).where(
            LoginRateLimitBucket.scope == "google_native_start",
        )
    )

    response = api_client.post(
        "/v1/auth/google/native/start",
        json={},
    )

    after = db_session.scalar(
        select(LoginRateLimitBucket.attempts).where(
            LoginRateLimitBucket.scope == "google_native_start",
        )
    )

    assert response.status_code == 429
    assert after == before


def test_google_native_complete_rate_limit_returns_429(
    api_client,
    db_session,
):
    for _ in range(GOOGLE_NATIVE_COMPLETE_ATTEMPT_LIMIT):
        consume_google_login_rate_limit(
            db_session,
            scope="google_native_complete",
            ip_address="testclient",
        )

    response = api_client.post(
        "/v1/auth/google/native/complete",
        json=google_native_complete_payload(),
    )

    assert response.status_code == 429
    assert "Retry-After" in response.headers


def test_blocked_google_native_complete_does_not_increment_counter(
    api_client,
    db_session,
):
    for _ in range(GOOGLE_NATIVE_COMPLETE_ATTEMPT_LIMIT):
        consume_google_login_rate_limit(
            db_session,
            scope="google_native_complete",
            ip_address="testclient",
        )

    before = db_session.scalar(
        select(LoginRateLimitBucket.attempts).where(
            LoginRateLimitBucket.scope == "google_native_complete",
        )
    )

    response = api_client.post(
        "/v1/auth/google/native/complete",
        json=google_native_complete_payload(),
    )

    after = db_session.scalar(
        select(LoginRateLimitBucket.attempts).where(
            LoginRateLimitBucket.scope == "google_native_complete",
        )
    )

    assert response.status_code == 429
    assert after == before
