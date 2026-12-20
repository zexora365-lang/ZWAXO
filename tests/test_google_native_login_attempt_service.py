
import hashlib
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.config import Settings
from zwaxo.database.models import Base, GoogleNativeLoginAttempt
from zwaxo.identity import google_native_login_attempt_service as service
from zwaxo.identity.google_native_login_attempt_service import (
    GoogleNativeLoginAttemptError,
    consume_google_native_login_attempt,
    create_google_native_login_attempt,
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
def configured_settings(monkeypatch):
    settings = Settings(
        _env_file=None,
        google_login_attempt_expire_seconds=300,
    )

    monkeypatch.setattr(
        service,
        "get_settings",
        lambda: settings,
    )

    return settings


def test_create_attempt_generates_random_state_and_nonce(
    db_session,
    configured_settings,
):
    attempt = create_google_native_login_attempt(db_session)

    assert len(attempt.state) >= 40
    assert len(attempt.nonce) >= 40
    assert attempt.state != attempt.nonce


def test_create_attempt_generates_unique_state_and_nonce(
    db_session,
    configured_settings,
):
    first = create_google_native_login_attempt(db_session)
    second = create_google_native_login_attempt(db_session)

    assert first.state != second.state
    assert first.nonce != second.nonce


def test_create_attempt_stores_only_state_and_nonce_hashes(
    db_session,
    configured_settings,
):
    attempt = create_google_native_login_attempt(db_session)

    stored = db_session.get(
        GoogleNativeLoginAttempt,
        attempt.attempt_id,
    )

    assert stored is not None

    assert stored.state_hash == hashlib.sha256(
        attempt.state.encode()
    ).hexdigest()

    assert stored.nonce_hash == hashlib.sha256(
        attempt.nonce.encode()
    ).hexdigest()

    assert stored.state_hash != attempt.state
    assert stored.nonce_hash != attempt.nonce


def test_create_attempt_uses_configured_expiration(
    db_session,
    configured_settings,
):
    before = datetime.now(UTC)

    attempt = create_google_native_login_attempt(db_session)

    after = datetime.now(UTC)

    assert before + timedelta(seconds=300) <= attempt.expires_at
    assert attempt.expires_at <= after + timedelta(seconds=300)


def test_consume_attempt_returns_trusted_data_once(
    db_session,
    configured_settings,
):
    created = create_google_native_login_attempt(db_session)

    consumed = consume_google_native_login_attempt(
        db_session,
        state=created.state,
    )

    assert consumed.attempt_id == created.attempt_id
    assert consumed.nonce_hash == hashlib.sha256(
        created.nonce.encode()
    ).hexdigest()

    assert consumed.expires_at == created.expires_at


def test_consumed_attempt_cannot_be_reused(
    db_session,
    configured_settings,
):
    created = create_google_native_login_attempt(db_session)

    consume_google_native_login_attempt(
        db_session,
        state=created.state,
    )

    with pytest.raises(GoogleNativeLoginAttemptError):
        consume_google_native_login_attempt(
            db_session,
            state=created.state,
        )


def test_consume_attempt_rejects_unknown_state(
    db_session,
    configured_settings,
):
    with pytest.raises(GoogleNativeLoginAttemptError):
        consume_google_native_login_attempt(
            db_session,
            state="A" * 43,
        )


@pytest.mark.parametrize(
    "state",
    [
        "",
        "short",
        "state with spaces",
        "x" * 42,
        "x" * 129,
        "x" * 43 + "=",
        "x" * 42 + "!",
    ],
)
def test_consume_attempt_rejects_malformed_state(
    db_session,
    configured_settings,
    state,
):
    with pytest.raises(GoogleNativeLoginAttemptError):
        consume_google_native_login_attempt(
            db_session,
            state=state,
        )

    assert db_session.scalars(
        select(GoogleNativeLoginAttempt)
    ).all() == []


def test_consume_attempt_rejects_expired_attempt(
    db_session,
    configured_settings,
):
    created = create_google_native_login_attempt(db_session)

    stored = db_session.get(
        GoogleNativeLoginAttempt,
        created.attempt_id,
    )

    assert stored is not None

    stored.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db_session.commit()

    with pytest.raises(GoogleNativeLoginAttemptError):
        consume_google_native_login_attempt(
            db_session,
            state=created.state,
        )

    db_session.expire_all()

    stored = db_session.get(
        GoogleNativeLoginAttempt,
        created.attempt_id,
    )

    assert stored is not None
    assert stored.consumed_at is None


def test_consumption_persists_consumed_timestamp(
    db_session,
    configured_settings,
):
    created = create_google_native_login_attempt(db_session)

    consumed = consume_google_native_login_attempt(
        db_session,
        state=created.state,
    )

    db_session.expire_all()

    stored = db_session.get(
        GoogleNativeLoginAttempt,
        created.attempt_id,
    )

    assert stored is not None
    assert stored.consumed_at is not None
    assert stored.consumed_at.tzinfo is None or (
        stored.consumed_at.tzinfo is not None
    )

    assert consumed.attempt_id == stored.id
