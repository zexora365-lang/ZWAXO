
from datetime import UTC, datetime

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.database.models import Base, User, UserSecurityEvent
from zwaxo.identity.registration import register_user
from zwaxo.identity.schemas import RegistrationRequest
from zwaxo.identity.security_events import (
    ALLOWED_EVENT_TYPES,
    LOGIN_FAILED,
    LOGIN_SUCCEEDED,
    LOGOUT,
    PASSWORD_CHANGED,
    SESSION_REVOKED,
    InvalidSecurityEventError,
    record_security_event,
)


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


@pytest.fixture
def test_user(db_session: Session) -> User:
    registration = RegistrationRequest(
        username="security_user",
        email="security@example.com",
        password="Strong-Password-123!",
        display_name="Security User",
    )

    return register_user(db_session, registration)


@pytest.mark.parametrize(
    "event_type",
    [
        LOGIN_SUCCEEDED,
        LOGIN_FAILED,
        LOGOUT,
        SESSION_REVOKED,
        PASSWORD_CHANGED,
    ],
)
def test_supported_security_events_are_recorded(
    db_session: Session,
    test_user: User,
    event_type: str,
) -> None:
    event = record_security_event(
        db_session,
        user_id=test_user.id,
        event_type=event_type,
    )

    db_session.commit()

    stored_event = db_session.scalar(
        select(UserSecurityEvent).where(
            UserSecurityEvent.id == event.id
        )
    )

    assert stored_event is not None
    assert stored_event.user_id == test_user.id
    assert stored_event.event_type == event_type
    assert event_type in ALLOWED_EVENT_TYPES


def test_security_event_stores_optional_details(
    db_session: Session,
    test_user: User,
) -> None:
    event = record_security_event(
        db_session,
        user_id=test_user.id,
        event_type=LOGIN_SUCCEEDED,
        ip_address="192.0.2.10",
        device_name="Windows Desktop",
    )

    db_session.commit()
    db_session.refresh(event)

    assert event.ip_address == "192.0.2.10"
    assert event.device_name == "Windows Desktop"


def test_security_event_accepts_missing_optional_details(
    db_session: Session,
    test_user: User,
) -> None:
    event = record_security_event(
        db_session,
        user_id=test_user.id,
        event_type=LOGOUT,
    )

    db_session.commit()
    db_session.refresh(event)

    assert event.ip_address is None
    assert event.device_name is None


def test_security_event_normalizes_optional_details(
    db_session: Session,
    test_user: User,
) -> None:
    event = record_security_event(
        db_session,
        user_id=test_user.id,
        event_type=LOGIN_SUCCEEDED,
        ip_address=" 192.0.2.10 ",
        device_name=" Windows Desktop ",
    )

    assert event.ip_address == "192.0.2.10"
    assert event.device_name == "Windows Desktop"


def test_security_event_converts_blank_details_to_none(
    db_session: Session,
    test_user: User,
) -> None:
    event = record_security_event(
        db_session,
        user_id=test_user.id,
        event_type=LOGIN_SUCCEEDED,
        ip_address="   ",
        device_name=" ",
    )

    assert event.ip_address is None
    assert event.device_name is None


@pytest.mark.parametrize(
    "event_type",
    [
        "",
        "unknown_event",
        "LOGIN_SUCCEEDED",
        "password_reset",
    ],
)
def test_unsupported_event_type_is_rejected(
    db_session: Session,
    test_user: User,
    event_type: str,
) -> None:
    with pytest.raises(InvalidSecurityEventError):
        record_security_event(
            db_session,
            user_id=test_user.id,
            event_type=event_type,
        )


def test_ip_address_over_maximum_length_is_rejected(
    db_session: Session,
    test_user: User,
) -> None:
    with pytest.raises(ValueError, match="IP address"):
        record_security_event(
            db_session,
            user_id=test_user.id,
            event_type=LOGIN_SUCCEEDED,
            ip_address="1" * 46,
        )


def test_device_name_over_maximum_length_is_rejected(
    db_session: Session,
    test_user: User,
) -> None:
    with pytest.raises(ValueError, match="Device name"):
        record_security_event(
            db_session,
            user_id=test_user.id,
            event_type=LOGIN_SUCCEEDED,
            device_name="D" * 256,
        )


def test_security_event_uses_supplied_timestamp(
    db_session: Session,
    test_user: User,
) -> None:
    occurred_at = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)

    event = record_security_event(
        db_session,
        user_id=test_user.id,
        event_type=PASSWORD_CHANGED,
        occurred_at=occurred_at,
    )

    db_session.commit()
    db_session.refresh(event)

    # SQLite drops timezone information; interpret its returned
    # naive timestamp as UTC for this database-specific test.
    stored_timestamp = event.created_at.replace(tzinfo=UTC)

    assert stored_timestamp == occurred_at


def test_security_event_service_leaves_commit_to_caller(
    db_session: Session,
    test_user: User,
) -> None:
    event = record_security_event(
        db_session,
        user_id=test_user.id,
        event_type=LOGIN_SUCCEEDED,
    )

    # The event is pending in the caller's transaction.
    assert event in db_session.new

    # The caller can roll back the event.
    db_session.rollback()

    stored_event = db_session.scalar(
        select(UserSecurityEvent).where(
            UserSecurityEvent.id == event.id
        )
    )

    assert stored_event is None


def test_security_event_rolls_back_with_transaction(
    db_session: Session,
    test_user: User,
) -> None:
    event = record_security_event(
        db_session,
        user_id=test_user.id,
        event_type=LOGIN_SUCCEEDED,
    )

    db_session.flush()
    event_id = event.id

    db_session.rollback()

    stored_event = db_session.scalar(
        select(UserSecurityEvent).where(
            UserSecurityEvent.id == event_id
        )
    )

    assert stored_event is None
