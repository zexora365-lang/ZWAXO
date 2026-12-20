from unittest.mock import patch

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.config import get_settings
from zwaxo.database.models import Base, User, UserSession
from zwaxo.identity.account_provisioning import (
    ExternalIdentityData,
    provision_account,
)
from zwaxo.identity.google_session import (
    GoogleSessionError,
    create_google_session,
)
from zwaxo.identity.security_events import LOGIN_SUCCEEDED
from zwaxo.identity.tokens import hash_access_token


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


def google_identity(
    subject: str = "google-subject-001",
) -> ExternalIdentityData:
    return ExternalIdentityData(
        provider="google",
        issuer="https://accounts.google.com",
        subject=subject,
        email="google@example.com",
        email_verified=True,
    )


def create_google_user(db: Session) -> User:
    return provision_account(
        db,
        username="google_user",
        email="google@example.com",
        display_name="Google User",
        external_identity=google_identity(),
    )


def test_google_login_creates_session(
    db_session: Session,
) -> None:
    user = create_google_user(db_session)

    authenticated_user, token, expires_in = create_google_session(
        db_session,
        identity=google_identity(),
        device_name="Chrome",
        ip_address="127.0.0.1",
    )

    assert authenticated_user.id == user.id
    assert token
    assert expires_in == (get_settings().access_token_expire_minutes * 60)

    sessions = db_session.scalars(select(UserSession)).all()

    assert len(sessions) == 1
    assert sessions[0].user_id == user.id
    assert sessions[0].device_name == "Chrome"
    assert sessions[0].ip_address == "127.0.0.1"


def test_google_session_stores_only_hashed_token(
    db_session: Session,
) -> None:
    create_google_user(db_session)

    _, token, _ = create_google_session(
        db_session,
        identity=google_identity(),
    )

    session = db_session.scalars(select(UserSession)).one()

    assert session.token_hash != token
    assert session.token_hash == hash_access_token(token)


def test_google_login_records_security_event(
    db_session: Session,
) -> None:
    user = create_google_user(db_session)

    with patch("zwaxo.identity.google_session.record_security_event") as record_event:
        create_google_session(
            db_session,
            identity=google_identity(),
            device_name="Chrome",
            ip_address="127.0.0.1",
        )

    record_event.assert_called_once()

    kwargs = record_event.call_args.kwargs

    assert kwargs["user_id"] == user.id
    assert kwargs["event_type"] == LOGIN_SUCCEEDED
    assert kwargs["device_name"] == "Chrome"
    assert kwargs["ip_address"] == "127.0.0.1"


def test_unknown_google_identity_is_rejected(
    db_session: Session,
) -> None:
    create_google_user(db_session)

    with pytest.raises(GoogleSessionError):
        create_google_session(
            db_session,
            identity=google_identity(
                subject="unknown-subject",
            ),
        )

    assert db_session.scalars(select(UserSession)).all() == []


def test_inactive_user_cannot_login(
    db_session: Session,
) -> None:
    user = create_google_user(db_session)

    user.is_active = False
    db_session.commit()

    with pytest.raises(GoogleSessionError):
        create_google_session(
            db_session,
            identity=google_identity(),
        )

    assert db_session.scalars(select(UserSession)).all() == []


@pytest.mark.parametrize(
    ("provider", "issuer", "subject"),
    [
        (
            "other",
            "https://accounts.google.com",
            "google-subject-001",
        ),
        (
            "google",
            "https://invalid.example.com",
            "google-subject-001",
        ),
        (
            "google",
            "https://accounts.google.com",
            "",
        ),
    ],
)
def test_invalid_google_identity_is_rejected(
    db_session: Session,
    provider: str,
    issuer: str,
    subject: str,
) -> None:
    identity = ExternalIdentityData(
        provider=provider,
        issuer=issuer,
        subject=subject,
    )

    with pytest.raises(GoogleSessionError):
        create_google_session(
            db_session,
            identity=identity,
        )

    assert db_session.scalars(select(UserSession)).all() == []


def test_matching_email_does_not_link_account(
    db_session: Session,
) -> None:
    provision_account(
        db_session,
        username="password_user",
        email="google@example.com",
        display_name="Password User",
        password="Strong-Password-123!",
    )

    with pytest.raises(GoogleSessionError):
        create_google_session(
            db_session,
            identity=google_identity(),
        )

    assert db_session.scalars(select(UserSession)).all() == []


def test_each_login_creates_a_unique_token(
    db_session: Session,
) -> None:
    create_google_user(db_session)

    _, first_token, _ = create_google_session(
        db_session,
        identity=google_identity(),
    )

    _, second_token, _ = create_google_session(
        db_session,
        identity=google_identity(),
    )

    assert first_token != second_token

    sessions = db_session.scalars(select(UserSession)).all()

    assert len(sessions) == 2
