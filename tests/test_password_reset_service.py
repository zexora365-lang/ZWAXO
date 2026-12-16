
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.main import app
from zwaxo.database.dependencies import get_db
from zwaxo.database.models import Base, UserSecurityEvent
from zwaxo.identity.credentials import UserCredential
from zwaxo.identity.password_reset import PasswordResetToken
from zwaxo.identity.password_reset_email import PasswordResetEmail
from zwaxo.identity.password_reset_service import (
    InvalidPasswordResetTokenError,
    PasswordResetReuseError,
    confirm_password_reset,
    request_password_reset,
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


class FakePasswordResetEmailSender:
    def __init__(self) -> None:
        self.messages: list[PasswordResetEmail] = []

    def send_password_reset_email(
        self,
        message: PasswordResetEmail,
    ) -> None:
        self.messages.append(message)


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
def api_client(
    test_session_factory,
) -> Generator[TestClient, None, None]:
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
            "username": "reset_user",
            "email": "reset@example.com",
            "password": CURRENT_PASSWORD,
            "display_name": "Reset User",
        },
    )

    assert response.status_code == 201
    return response.json()


def login_user(
    api_client: TestClient,
    password: str = CURRENT_PASSWORD,
    device_name: str = "Test Device",
) -> str:
    response = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": "reset_user",
            "password": password,
            "device_name": device_name,
        },
    )

    assert response.status_code == 200
    return response.json()["access_token"]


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
        .where(User.username == "reset_user")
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


def test_reset_request_creates_hashed_token_and_sends_email(
    db_session: Session,
    registered_user: dict,
) -> None:
    sender = FakePasswordResetEmailSender()

    result = request_password_reset(
        db_session,
        email=" RESET@EXAMPLE.COM ",
        email_sender=sender,
    )

    assert result is None
    assert len(sender.messages) == 1

    message = sender.messages[0]

    assert message.recipient == "reset@example.com"
    assert message.reset_token
    assert message.expires_in_minutes >= 5

    reset = get_reset_token(
        db_session,
        message.reset_token,
    )

    assert reset.user_id is not None
    assert reset.token_hash != message.reset_token
    assert len(reset.token_hash) == 64
    assert reset.consumed_at is None
    assert reset.expires_at is not None


def test_reset_request_for_unknown_email_does_not_send_email(
    db_session: Session,
) -> None:
    sender = FakePasswordResetEmailSender()

    result = request_password_reset(
        db_session,
        email="unknown@example.com",
        email_sender=sender,
    )

    assert result is None
    assert sender.messages == []

    reset_tokens = list(
        db_session.scalars(select(PasswordResetToken)).all()
    )

    assert reset_tokens == []


def test_new_reset_request_invalidates_previous_token(
    db_session: Session,
    registered_user: dict,
) -> None:
    sender = FakePasswordResetEmailSender()

    request_password_reset(
        db_session,
        email="reset@example.com",
        email_sender=sender,
    )

    first_token = sender.messages[0].reset_token
    first_reset = get_reset_token(db_session, first_token)

    assert first_reset.consumed_at is None

    request_password_reset(
        db_session,
        email="reset@example.com",
        email_sender=sender,
    )

    second_token = sender.messages[1].reset_token

    db_session.refresh(first_reset)

    assert first_reset.consumed_at is not None
    assert first_token != second_token

    second_reset = get_reset_token(db_session, second_token)

    assert second_reset.consumed_at is None


def test_password_reset_changes_password_and_revokes_all_sessions(
    api_client: TestClient,
    db_session: Session,
    registered_user: dict,
) -> None:
    first_token = login_user(
        api_client,
        device_name="First Device",
    )
    second_token = login_user(
        api_client,
        device_name="Second Device",
    )

    first_session = get_user_session(db_session, first_token)
    second_session = get_user_session(db_session, second_token)

    sender = FakePasswordResetEmailSender()

    request_password_reset(
        db_session,
        email="reset@example.com",
        email_sender=sender,
    )

    raw_reset_token = sender.messages[0].reset_token

    revoked_count = confirm_password_reset(
        db_session,
        token=raw_reset_token,
        new_password=NEW_PASSWORD,
        ip_address="127.0.0.1",
        device_name="Recovery Device",
    )

    assert revoked_count == 2

    db_session.expire_all()

    first_session = get_user_session(db_session, first_token)
    second_session = get_user_session(db_session, second_token)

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
    assert events[0].device_name == "Recovery Device"
    assert events[0].ip_address == "127.0.0.1"

    replay_response = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": "reset_user",
            "password": CURRENT_PASSWORD,
        },
    )

    assert replay_response.status_code == 401

    new_login_response = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": "reset_user",
            "password": NEW_PASSWORD,
        },
    )

    assert new_login_response.status_code == 200


def test_password_reset_rejects_invalid_token(
    db_session: Session,
    registered_user: dict,
) -> None:
    with pytest.raises(InvalidPasswordResetTokenError):
        confirm_password_reset(
            db_session,
            token="invalid-reset-token",
            new_password=NEW_PASSWORD,
        )


def test_password_reset_rejects_expired_token(
    db_session: Session,
    registered_user: dict,
) -> None:
    sender = FakePasswordResetEmailSender()

    request_password_reset(
        db_session,
        email="reset@example.com",
        email_sender=sender,
    )

    raw_token = sender.messages[0].reset_token
    reset = get_reset_token(db_session, raw_token)

    reset.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db_session.commit()

    with pytest.raises(InvalidPasswordResetTokenError):
        confirm_password_reset(
            db_session,
            token=raw_token,
            new_password=NEW_PASSWORD,
        )

    db_session.refresh(reset)

    assert reset.consumed_at is None


def test_password_reset_rejects_reusing_current_password(
    db_session: Session,
    registered_user: dict,
) -> None:
    sender = FakePasswordResetEmailSender()

    request_password_reset(
        db_session,
        email="reset@example.com",
        email_sender=sender,
    )

    raw_token = sender.messages[0].reset_token

    with pytest.raises(PasswordResetReuseError):
        confirm_password_reset(
            db_session,
            token=raw_token,
            new_password=CURRENT_PASSWORD,
        )

    reset = get_reset_token(db_session, raw_token)

    assert reset.consumed_at is None

    credential = get_user_credential(db_session)

    assert verify_password(
        CURRENT_PASSWORD,
        credential.password_hash,
    )


def test_password_reset_rolls_back_if_security_event_fails(
    db_session: Session,
    registered_user: dict,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sender = FakePasswordResetEmailSender()

    request_password_reset(
        db_session,
        email="reset@example.com",
        email_sender=sender,
    )

    raw_token = sender.messages[0].reset_token
    reset = get_reset_token(db_session, raw_token)
    credential = get_user_credential(db_session)

    original_password_hash = credential.password_hash
    original_password_changed_at = credential.password_changed_at

    def fail_recording_event(*args, **kwargs):
        raise RuntimeError("Simulated security event storage failure.")

    monkeypatch.setattr(
        "zwaxo.identity.password_reset_service.record_security_event",
        fail_recording_event,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated security event storage failure",
    ):
        confirm_password_reset(
            db_session,
            token=raw_token,
            new_password=NEW_PASSWORD,
        )

    db_session.expire_all()

    reset = get_reset_token(db_session, raw_token)
    credential = get_user_credential(db_session)

    assert reset.consumed_at is None
    assert credential.password_hash == original_password_hash
    assert credential.password_changed_at == original_password_changed_at

    events = list(
        db_session.scalars(
            select(UserSecurityEvent).where(
                UserSecurityEvent.event_type == PASSWORD_RESET
            )
        ).all()
    )

    assert events == []
