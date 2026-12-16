
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.config import Settings
from zwaxo.core.main import app
from zwaxo.database.dependencies import get_db
from zwaxo.database.models import Base, UserSecurityEvent
from zwaxo.identity.credentials import UserCredential
from zwaxo.identity.password_reset import PasswordResetToken
from zwaxo.identity.password_reset_email import (
    PasswordResetEmail,
    PasswordResetEmailDeliveryError,
    get_password_reset_email_sender,
)
from zwaxo.identity.password_reset_rate_limiter import (
    PasswordResetRateLimitBucket,
)
from zwaxo.identity.passwords import verify_password
from zwaxo.identity.security_events import PASSWORD_RESET
from zwaxo.identity.session import UserSession
from zwaxo.identity.tokens import (
    hash_access_token,
    hash_password_reset_token,
)
from zwaxo.identity.user import User

CURRENT_PASSWORD = "Strong-Password-123!"
NEW_PASSWORD = "New-Strong-456!"
RATE_LIMIT_SECRET = "test-password-reset-secret-32-characters-minimum"


class FakePasswordResetEmailSender:
    def __init__(self) -> None:
        self.messages: list[PasswordResetEmail] = []

    def send_password_reset_email(
        self,
        message: PasswordResetEmail,
    ) -> None:
        self.messages.append(message)


class FailingPasswordResetEmailSender:
    def __init__(self) -> None:
        self.messages: list[PasswordResetEmail] = []

    def send_password_reset_email(
        self,
        message: PasswordResetEmail,
    ) -> None:
        self.messages.append(message)
        raise PasswordResetEmailDeliveryError(
            "Simulated email delivery failure."
        )


@pytest.fixture(autouse=True)
def configure_password_reset_rate_limiter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    test_settings = Settings(
        password_reset_rate_limit_hmac_secret=SecretStr(
            RATE_LIMIT_SECRET
        )
    )

    monkeypatch.setattr(
        "zwaxo.identity.password_reset_rate_limiter.get_settings",
        lambda: test_settings,
    )


@pytest.fixture
def test_session_factory():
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

    def override_get_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    yield session_factory

    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def email_sender() -> FakePasswordResetEmailSender:
    return FakePasswordResetEmailSender()


@pytest.fixture
def api_client(
    test_session_factory,
    email_sender: FakePasswordResetEmailSender,
) -> Generator[TestClient, None, None]:
    app.dependency_overrides[
        get_password_reset_email_sender
    ] = lambda: email_sender

    with TestClient(app) as client:
        yield client


@pytest.fixture
def db_session(
    test_session_factory,
) -> Generator[Session, None, None]:
    with test_session_factory() as session:
        yield session


@pytest.fixture
def registered_user(api_client: TestClient) -> dict:
    response = api_client.post(
        "/v1/auth/register",
        json={
            "username": "reset_api_user",
            "email": "reset-api@example.com",
            "password": CURRENT_PASSWORD,
            "display_name": "Reset API User",
        },
    )

    assert response.status_code == 201
    return response.json()


def login_user(
    api_client: TestClient,
    password: str = CURRENT_PASSWORD,
    device_name: str = "Reset API Test Device",
) -> str:
    response = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": "reset_api_user",
            "password": password,
            "device_name": device_name,
        },
    )

    assert response.status_code == 200
    return response.json()["access_token"]


def request_reset(
    api_client: TestClient,
    email: str = "reset-api@example.com",
):
    return api_client.post(
        "/v1/auth/password/reset/request",
        json={"email": email},
    )


def get_reset_token(
    db_session: Session,
    raw_token: str,
) -> PasswordResetToken:
    reset = db_session.scalar(
        select(PasswordResetToken).where(
            PasswordResetToken.token_hash
            == hash_password_reset_token(raw_token)
        )
    )

    assert reset is not None
    return reset


def get_user_credential(
    db_session: Session,
) -> UserCredential:
    credential = db_session.scalar(
        select(UserCredential)
        .join(User)
        .where(User.username == "reset_api_user")
    )

    assert credential is not None
    return credential


def get_user_session(
    db_session: Session,
    access_token: str,
) -> UserSession:
    user_session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(access_token)
        )
    )

    assert user_session is not None
    return user_session


def test_reset_request_returns_same_public_response_for_known_and_unknown_email(
    api_client: TestClient,
    registered_user: dict,
    email_sender: FakePasswordResetEmailSender,
) -> None:
    known_response = request_reset(api_client)

    unknown_response = request_reset(
        api_client,
        email="unknown-reset@example.com",
    )

    assert known_response.status_code == 202
    assert unknown_response.status_code == 202
    assert known_response.json() == unknown_response.json()

    assert known_response.json() == {
        "detail": (
            "If an eligible account exists, password-reset "
            "instructions will be sent."
        )
    }

    assert len(email_sender.messages) == 1
    assert email_sender.messages[0].recipient == (
        "reset-api@example.com"
    )

    assert email_sender.messages[0].reset_token not in (
        known_response.text
    )


def test_reset_request_does_not_expose_token_in_response(
    api_client: TestClient,
    registered_user: dict,
    email_sender: FakePasswordResetEmailSender,
    db_session: Session,
) -> None:
    response = request_reset(api_client)

    assert response.status_code == 202
    assert len(email_sender.messages) == 1

    raw_token = email_sender.messages[0].reset_token
    assert raw_token not in response.text

    reset = get_reset_token(db_session, raw_token)

    assert reset.token_hash != raw_token
    assert len(reset.token_hash) == 64


def test_reset_request_rate_limit_blocks_excessive_requests(
    api_client: TestClient,
    registered_user: dict,
    email_sender: FakePasswordResetEmailSender,
    db_session: Session,
) -> None:
    first_response = request_reset(api_client)
    second_response = request_reset(api_client)
    third_response = request_reset(api_client)

    assert first_response.status_code == 202
    assert second_response.status_code == 202
    assert third_response.status_code == 429
    assert "Retry-After" in third_response.headers

    assert len(email_sender.messages) == 2

    buckets = list(
        db_session.scalars(
            select(PasswordResetRateLimitBucket).where(
                PasswordResetRateLimitBucket.scope == "request_email"
            )
        ).all()
    )

    assert len(buckets) == 1
    assert buckets[0].attempts >= 3


def test_reset_request_provider_failure_keeps_generic_response_and_consumes_token(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    failing_sender = FailingPasswordResetEmailSender()

    monkeypatch.setitem(
        app.dependency_overrides,
        get_password_reset_email_sender,
        lambda: failing_sender,
    )

    response = request_reset(api_client)

    assert response.status_code == 202
    assert response.json() == {
        "detail": (
            "If an eligible account exists, password-reset "
            "instructions will be sent."
        )
    }

    assert len(failing_sender.messages) == 1

    raw_token = failing_sender.messages[0].reset_token
    reset = get_reset_token(db_session, raw_token)

    assert reset.consumed_at is not None


def test_reset_confirmation_changes_password_and_revokes_all_sessions(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
    email_sender: FakePasswordResetEmailSender,
) -> None:
    first_access_token = login_user(
        api_client,
        device_name="First Device",
    )

    second_access_token = login_user(
        api_client,
        device_name="Second Device",
    )

    first_session = get_user_session(
        db_session,
        first_access_token,
    )

    second_session = get_user_session(
        db_session,
        second_access_token,
    )

    request_response = request_reset(api_client)

    assert request_response.status_code == 202
    assert len(email_sender.messages) == 1

    raw_reset_token = email_sender.messages[0].reset_token

    response = api_client.post(
        "/v1/auth/password/reset/confirm",
        json={
            "token": raw_reset_token,
            "new_password": NEW_PASSWORD,
        },
    )

    assert response.status_code == 204

    db_session.expire_all()

    first_session = get_user_session(
        db_session,
        first_access_token,
    )

    second_session = get_user_session(
        db_session,
        second_access_token,
    )

    assert first_session.revoked_at is not None
    assert second_session.revoked_at is not None

    credential = get_user_credential(db_session)

    assert verify_password(
        NEW_PASSWORD,
        credential.password_hash,
    )
    assert credential.password_changed_at is not None

    reset = get_reset_token(db_session, raw_reset_token)
    assert reset.consumed_at is not None

    events = list(
        db_session.scalars(
            select(UserSecurityEvent).where(
                UserSecurityEvent.user_id == reset.user_id,
                UserSecurityEvent.event_type == PASSWORD_RESET,
            )
        ).all()
    )

    assert len(events) == 1

    old_password_login = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": "reset_api_user",
            "password": CURRENT_PASSWORD,
        },
    )

    assert old_password_login.status_code == 401

    new_password_login = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": "reset_api_user",
            "password": NEW_PASSWORD,
        },
    )

    assert new_password_login.status_code == 200


def test_reset_confirmation_rejects_invalid_token(
    api_client: TestClient,
) -> None:
    response = api_client.post(
        "/v1/auth/password/reset/confirm",
        json={
            "token": "invalid-reset-token",
            "new_password": NEW_PASSWORD,
        },
    )

    assert response.status_code == 400
    assert response.json() == {
        "detail": "The password-reset token is invalid or expired."
    }


def test_reset_confirmation_rejects_reusing_consumed_token(
    api_client: TestClient,
    registered_user: dict,
    email_sender: FakePasswordResetEmailSender,
) -> None:
    request_response = request_reset(api_client)

    assert request_response.status_code == 202
    raw_token = email_sender.messages[0].reset_token

    first_response = api_client.post(
        "/v1/auth/password/reset/confirm",
        json={
            "token": raw_token,
            "new_password": NEW_PASSWORD,
        },
    )

    assert first_response.status_code == 204

    replay_response = api_client.post(
        "/v1/auth/password/reset/confirm",
        json={
            "token": raw_token,
            "new_password": "Another-Strong-789!",
        },
    )

    assert replay_response.status_code == 400


def test_reset_confirmation_rejects_weak_password(
    api_client: TestClient,
) -> None:
    response = api_client.post(
        "/v1/auth/password/reset/confirm",
        json={
            "token": "some-token",
            "new_password": "weak",
        },
    )

    assert response.status_code == 422


def test_reset_confirmation_rate_limit_blocks_excessive_attempts(
    api_client: TestClient,
    db_session: Session,
) -> None:
    for _ in range(9):
        response = api_client.post(
            "/v1/auth/password/reset/confirm",
            json={
                "token": "invalid-reset-token",
                "new_password": NEW_PASSWORD,
            },
        )

        assert response.status_code == 400

    blocked_response = api_client.post(
        "/v1/auth/password/reset/confirm",
        json={
            "token": "invalid-reset-token",
            "new_password": NEW_PASSWORD,
        },
    )

    assert blocked_response.status_code == 429
    assert "Retry-After" in blocked_response.headers

    buckets = list(
        db_session.scalars(
            select(PasswordResetRateLimitBucket).where(
                PasswordResetRateLimitBucket.scope == "confirm_ip"
            )
        ).all()
    )

    assert len(buckets) == 1
    assert buckets[0].attempts >= 10
