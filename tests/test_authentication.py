
from datetime import UTC, datetime

import pytest
from pwdlib.hashers.argon2 import Argon2Hasher
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.database.models import (
    Base,
    User,
    UserSecurityEvent,
    UserSession,
)
from zwaxo.identity.authentication import (
    AuthenticationError,
    authenticate_user,
)
from zwaxo.identity.registration import register_user
from zwaxo.identity.schemas import RegistrationRequest
from zwaxo.identity.security_events import LOGIN_FAILED, LOGIN_SUCCEEDED
from zwaxo.identity.tokens import hash_access_token


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(bind=engine)

    test_session_factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    with test_session_factory() as session:
        yield session

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def create_test_user(
    db_session: Session,
    username: str = "test_user",
    email: str = "test@example.com",
) -> User:
    registration = RegistrationRequest(
        username=username,
        email=email,
        password="Strong-Password-123!",
        display_name="Test User",
    )

    return register_user(db_session, registration)


def test_login_with_username_succeeds(
    db_session: Session,
) -> None:
    create_test_user(db_session)

    user, token, expires_in = authenticate_user(
        db_session,
        "test_user",
        "Strong-Password-123!",
    )

    assert user.username == "test_user"
    assert isinstance(token, str)
    assert len(token) >= 40
    assert expires_in == 1800


def test_login_with_email_succeeds(
    db_session: Session,
) -> None:
    create_test_user(db_session)

    user, token, _ = authenticate_user(
        db_session,
        "TEST@example.com",
        "Strong-Password-123!",
    )

    assert user.email == "test@example.com"
    assert token


def test_login_creates_hashed_database_session(
    db_session: Session,
) -> None:
    create_test_user(db_session)

    _, token, _ = authenticate_user(
        db_session,
        "test_user",
        "Strong-Password-123!",
        device_name="Test Device",
        ip_address="127.0.0.1",
    )

    stored_session = db_session.scalar(
        select(UserSession)
    )

    assert stored_session is not None
    assert stored_session.token_hash == hash_access_token(token)
    assert stored_session.token_hash != token
    assert stored_session.device_name == "Test Device"
    assert stored_session.ip_address == "127.0.0.1"
    assert stored_session.revoked_at is None
    assert stored_session.expires_at is not None

    expiry = stored_session.expires_at

    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=UTC)

    assert expiry > datetime.now(UTC)


def test_successful_login_records_security_event(
    db_session: Session,
) -> None:
    user = create_test_user(db_session)

    authenticate_user(
        db_session,
        "test_user",
        "Strong-Password-123!",
        device_name="Windows Desktop",
        ip_address="192.0.2.10",
    )

    events = db_session.scalars(
        select(UserSecurityEvent).where(
            UserSecurityEvent.user_id == user.id
        )
    ).all()

    assert len(events) == 1

    event = events[0]

    assert event.event_type == LOGIN_SUCCEEDED
    assert event.device_name == "Windows Desktop"
    assert event.ip_address == "192.0.2.10"
    assert event.created_at is not None


def test_multiple_logins_record_one_event_per_login(
    db_session: Session,
) -> None:
    user = create_test_user(db_session)

    authenticate_user(
        db_session,
        "test_user",
        "Strong-Password-123!",
    )

    authenticate_user(
        db_session,
        "test_user",
        "Strong-Password-123!",
    )

    events = db_session.scalars(
        select(UserSecurityEvent).where(
            UserSecurityEvent.user_id == user.id,
            UserSecurityEvent.event_type == LOGIN_SUCCEEDED,
        )
    ).all()

    assert len(events) == 2


def test_login_event_does_not_contain_access_token_or_password(
    db_session: Session,
) -> None:
    user = create_test_user(db_session)
    password = "Strong-Password-123!"

    _, token, _ = authenticate_user(
        db_session,
        "test_user",
        password,
    )

    event = db_session.scalar(
        select(UserSecurityEvent).where(
            UserSecurityEvent.user_id == user.id
        )
    )

    assert event is not None

    event_values = [
        str(event.id),
        str(event.user_id),
        event.event_type,
        event.ip_address or "",
        event.device_name or "",
        str(event.created_at),
    ]

    event_text = " ".join(event_values)

    assert token not in event_text
    assert password not in event_text


def test_invalid_password_is_rejected(
    db_session: Session,
) -> None:
    create_test_user(db_session)

    with pytest.raises(AuthenticationError):
        authenticate_user(
            db_session,
            "test_user",
            "Wrong-Password-123!",
        )

    assert db_session.scalar(select(UserSession)) is None


def test_invalid_password_records_failed_login_event(
    db_session: Session,
) -> None:
    user = create_test_user(db_session)

    with pytest.raises(AuthenticationError):
        authenticate_user(
            db_session,
            "test_user",
            "Wrong-Password-123!",
            device_name="Windows Desktop",
            ip_address="192.0.2.20",
        )

    events = db_session.scalars(
        select(UserSecurityEvent).where(
            UserSecurityEvent.user_id == user.id
        )
    ).all()

    assert len(events) == 1
    assert events[0].event_type == LOGIN_FAILED
    assert events[0].device_name == "Windows Desktop"
    assert events[0].ip_address == "192.0.2.20"

    assert db_session.scalar(select(UserSession)) is None


def test_unknown_user_is_rejected(
    db_session: Session,
) -> None:
    with pytest.raises(AuthenticationError):
        authenticate_user(
            db_session,
            "unknown_user",
            "Strong-Password-123!",
        )

    assert db_session.scalar(select(UserSession)) is None


def test_unknown_account_does_not_create_user_specific_event(
    db_session: Session,
) -> None:
    with pytest.raises(AuthenticationError):
        authenticate_user(
            db_session,
            "unknown_user",
            "Wrong-Password-123!",
        )

    assert db_session.scalar(
        select(UserSecurityEvent)
    ) is None

    assert db_session.scalar(select(UserSession)) is None


def test_inactive_user_is_rejected(
    db_session: Session,
) -> None:
    user = create_test_user(db_session)
    user.is_active = False
    db_session.commit()

    with pytest.raises(AuthenticationError):
        authenticate_user(
            db_session,
            "test_user",
            "Strong-Password-123!",
        )

    assert db_session.scalar(select(UserSession)) is None


def test_inactive_account_records_failed_login_event(
    db_session: Session,
) -> None:
    user = create_test_user(db_session)
    user.is_active = False
    db_session.commit()

    with pytest.raises(AuthenticationError):
        authenticate_user(
            db_session,
            "test_user",
            "Strong-Password-123!",
        )

    events = db_session.scalars(
        select(UserSecurityEvent).where(
            UserSecurityEvent.user_id == user.id
        )
    ).all()

    assert len(events) == 1
    assert events[0].event_type == LOGIN_FAILED
    assert db_session.scalar(select(UserSession)) is None


def test_legacy_password_hash_is_upgraded_on_login(
    db_session: Session,
) -> None:
    user = create_test_user(db_session)

    legacy_hasher = Argon2Hasher(
        time_cost=1,
        memory_cost=1024,
        parallelism=1,
    )

    legacy_hash = legacy_hasher.hash(
        "Strong-Password-123!"
    )

    assert user.credential is not None
    user.credential.password_hash = legacy_hash
    db_session.commit()

    authenticate_user(
        db_session,
        "test_user",
        "Strong-Password-123!",
    )

    db_session.refresh(user.credential)

    assert user.credential.password_hash != legacy_hash
    assert user.credential.password_hash.startswith("$argon2id$")
    assert user.credential.password_changed_at is not None


def test_login_creates_only_one_session_per_request(
    db_session: Session,
) -> None:
    create_test_user(db_session)

    authenticate_user(
        db_session,
        "test_user",
        "Strong-Password-123!",
    )

    sessions = db_session.scalars(
        select(UserSession)
    ).all()

    assert len(sessions) == 1


def test_multiple_logins_create_distinct_sessions(
    db_session: Session,
) -> None:
    create_test_user(db_session)

    _, first_token, _ = authenticate_user(
        db_session,
        "test_user",
        "Strong-Password-123!",
    )

    _, second_token, _ = authenticate_user(
        db_session,
        "test_user",
        "Strong-Password-123!",
    )

    assert first_token != second_token

    sessions = db_session.scalars(
        select(UserSession)
    ).all()

    assert len(sessions) == 2
    assert sessions[0].token_hash != sessions[1].token_hash


def test_missing_credentials_are_rejected(
    db_session: Session,
) -> None:
    user = create_test_user(db_session)
    credential = user.credential

    assert credential is not None

    db_session.delete(credential)
    db_session.commit()

    with pytest.raises(AuthenticationError):
        authenticate_user(
            db_session,
            "test_user",
            "Strong-Password-123!",
        )
