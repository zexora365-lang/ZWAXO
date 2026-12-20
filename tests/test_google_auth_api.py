import base64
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
    GoogleLoginAttempt,
    LoginRateLimitBucket,
    UserSession,
)
from zwaxo.identity.account_provisioning import (
    ExternalIdentityData,
    provision_account,
)
from zwaxo.identity.login_rate_limiter import (
    GOOGLE_COMPLETE_ATTEMPT_LIMIT,
    GOOGLE_START_ATTEMPT_LIMIT,
    consume_google_login_rate_limit,
)

CLIENT_ID = "zwaxo-test-client"
REDIRECT_URI = "https://app.zwaxo.com/auth/google/callback"

CODE_VERIFIER = "A" * 43
CODE_CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(CODE_VERIFIER.encode()).digest())
    .decode()
    .rstrip("=")
)


@pytest.fixture
def google_environment(monkeypatch):
    monkeypatch.setenv(
        "ZWAXO_LOGIN_RATE_LIMIT_HMAC_SECRET",
        "test-login-rate-limit-secret-32-characters-minimum",
    )
    monkeypatch.setenv(
        "ZWAXO_GOOGLE_OAUTH_CLIENT_IDS",
        CLIENT_ID,
    )
    monkeypatch.setenv(
        "ZWAXO_GOOGLE_OAUTH_REDIRECT_URIS",
        REDIRECT_URI,
    )
    monkeypatch.setenv(
        "ZWAXO_GOOGLE_OAUTH_CLIENT_REDIRECT_PAIRS",
        f'{{"{CLIENT_ID}":["{REDIRECT_URI}"]}}',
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
def api_client(db_session, google_environment):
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


def google_start_payload(**overrides):
    payload = {
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "code_challenge": CODE_CHALLENGE,
    }
    payload.update(overrides)
    return payload


def google_complete_payload(**overrides):
    payload = {
        "authorization_code": "test-authorization-code",
        "state": "test-state",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": CODE_VERIFIER,
    }
    payload.update(overrides)
    return payload


def google_identity(
    subject="google-test-subject",
    email="google-test@example.com",
):
    return ExternalIdentityData(
        provider="google",
        issuer="https://accounts.google.com",
        subject=subject,
        email=email,
        email_verified=True,
    )


def create_linked_google_user(db_session):
    return provision_account(
        db_session,
        username="google_test_user",
        email="google-test@example.com",
        display_name="Google Test User",
        external_identity=google_identity(),
    )


def test_google_start_creates_attempt(
    api_client,
    db_session,
):
    response = api_client.post(
        "/v1/auth/google/start",
        json=google_start_payload(),
    )

    assert response.status_code == 200

    data = response.json()

    assert data["attempt_id"]
    assert data["state"]
    assert data["nonce"]
    assert data["expires_at"]

    stored = db_session.get(
        GoogleLoginAttempt,
        UUID(data["attempt_id"]),
    )

    assert stored is not None

    assert stored.state_hash == hashlib.sha256(data["state"].encode()).hexdigest()

    assert stored.nonce_hash == hashlib.sha256(data["nonce"].encode()).hexdigest()

    assert stored.state_hash != data["state"]
    assert stored.nonce_hash != data["nonce"]


def test_google_start_rejects_unapproved_client(api_client):
    response = api_client.post(
        "/v1/auth/google/start",
        json=google_start_payload(
            client_id="unapproved-client",
        ),
    )

    assert response.status_code == 400


def test_google_start_rejects_unapproved_redirect(api_client):
    response = api_client.post(
        "/v1/auth/google/start",
        json=google_start_payload(
            redirect_uri="https://attacker.example/callback",
        ),
    )

    assert response.status_code == 400


def test_google_start_rejects_invalid_pkce_challenge(api_client):
    response = api_client.post(
        "/v1/auth/google/start",
        json=google_start_payload(
            code_challenge="invalid",
        ),
    )

    assert response.status_code == 422


def test_google_start_rejects_unexpected_fields(api_client):
    response = api_client.post(
        "/v1/auth/google/start",
        json=google_start_payload(
            unexpected_secret="must-not-be-accepted",
        ),
    )

    assert response.status_code == 422
    assert "must-not-be-accepted" not in response.text


def test_google_complete_rejects_unknown_state(api_client):
    response = api_client.post(
        "/v1/auth/google/complete",
        json=google_complete_payload(),
    )

    assert response.status_code == 400


def test_google_complete_rejects_wrong_pkce_verifier(api_client):
    start_response = api_client.post(
        "/v1/auth/google/start",
        json=google_start_payload(),
    )

    assert start_response.status_code == 200

    response = api_client.post(
        "/v1/auth/google/complete",
        json=google_complete_payload(
            state=start_response.json()["state"],
            code_verifier="B" * 43,
        ),
    )

    assert response.status_code == 400


def test_google_complete_success_creates_session(
    api_client,
    db_session,
    monkeypatch,
):
    user = create_linked_google_user(db_session)

    identity = google_identity()

    def fake_authenticate(
        authorization_code,
        *,
        attempt,
        code_verifier,
    ):
        assert authorization_code == "test-authorization-code"
        assert code_verifier == CODE_VERIFIER
        assert attempt.client_id == CLIENT_ID

        return identity

    monkeypatch.setattr(
        "zwaxo.core.main.authenticate_google_identity",
        fake_authenticate,
    )

    start_response = api_client.post(
        "/v1/auth/google/start",
        json=google_start_payload(),
    )

    assert start_response.status_code == 200

    response = api_client.post(
        "/v1/auth/google/complete",
        json=google_complete_payload(
            state=start_response.json()["state"],
        ),
    )

    assert response.status_code == 200

    token_data = response.json()

    assert token_data["access_token"]
    assert token_data["token_type"].lower() == "bearer"
    assert token_data["user"]["id"] == str(user.id)

    sessions = db_session.scalars(
        select(UserSession).where(UserSession.user_id == user.id)
    ).all()

    assert len(sessions) == 1
    assert sessions[0].ip_address == "testclient"


def test_google_complete_cannot_reuse_consumed_attempt(
    api_client,
    db_session,
    monkeypatch,
):
    create_linked_google_user(db_session)

    monkeypatch.setattr(
        "zwaxo.core.main.authenticate_google_identity",
        lambda *args, **kwargs: google_identity(),
    )

    start_response = api_client.post(
        "/v1/auth/google/start",
        json=google_start_payload(),
    )

    assert start_response.status_code == 200

    payload = google_complete_payload(
        state=start_response.json()["state"],
    )

    first_response = api_client.post(
        "/v1/auth/google/complete",
        json=payload,
    )

    assert first_response.status_code == 200

    second_response = api_client.post(
        "/v1/auth/google/complete",
        json=payload,
    )

    assert second_response.status_code == 400


def test_google_complete_rejects_unlinked_identity(
    api_client,
    monkeypatch,
):
    monkeypatch.setattr(
        "zwaxo.core.main.authenticate_google_identity",
        lambda *args, **kwargs: google_identity(
            subject="unlinked-google-subject",
            email="unlinked@example.com",
        ),
    )

    start_response = api_client.post(
        "/v1/auth/google/start",
        json=google_start_payload(),
    )

    assert start_response.status_code == 200

    response = api_client.post(
        "/v1/auth/google/complete",
        json=google_complete_payload(
            state=start_response.json()["state"],
        ),
    )

    assert response.status_code == 401


def test_google_start_rate_limit_returns_429(
    api_client,
    db_session,
):
    for _ in range(GOOGLE_START_ATTEMPT_LIMIT):
        consume_google_login_rate_limit(
            db_session,
            scope="google_start",
            ip_address="testclient",
        )

    response = api_client.post(
        "/v1/auth/google/start",
        json=google_start_payload(),
    )

    assert response.status_code == 429
    assert "Retry-After" in response.headers


def test_blocked_google_start_does_not_increment_counter(
    api_client,
    db_session,
):
    for _ in range(GOOGLE_START_ATTEMPT_LIMIT):
        consume_google_login_rate_limit(
            db_session,
            scope="google_start",
            ip_address="testclient",
        )

    before = db_session.scalar(
        select(LoginRateLimitBucket.attempts).where(
            LoginRateLimitBucket.scope == "google_start",
        )
    )

    response = api_client.post(
        "/v1/auth/google/start",
        json=google_start_payload(),
    )

    after = db_session.scalar(
        select(LoginRateLimitBucket.attempts).where(
            LoginRateLimitBucket.scope == "google_start",
        )
    )

    assert response.status_code == 429
    assert after == before


def test_google_complete_rate_limit_returns_429(
    api_client,
    db_session,
):
    for _ in range(GOOGLE_COMPLETE_ATTEMPT_LIMIT):
        consume_google_login_rate_limit(
            db_session,
            scope="google_complete",
            ip_address="testclient",
        )

    response = api_client.post(
        "/v1/auth/google/complete",
        json=google_complete_payload(),
    )

    assert response.status_code == 429
    assert "Retry-After" in response.headers


def test_google_complete_validation_does_not_expose_values(
    api_client,
):
    secret_value = "sensitive-authorization-code-value"

    response = api_client.post(
        "/v1/auth/google/complete",
        json={
            "authorization_code": secret_value,
            "state": "test-state",
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": "invalid-verifier",
            "unexpected_field": "private-value",
        },
    )

    assert response.status_code == 422
    assert secret_value not in response.text
    assert "private-value" not in response.text
