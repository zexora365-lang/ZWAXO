
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.database.models import Base, GoogleLoginAttempt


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


def create_attempt(
    *,
    state_hash: str = "a" * 64,
    nonce_hash: str = "b" * 64,
    code_challenge: str = "c" * 43,
) -> GoogleLoginAttempt:
    return GoogleLoginAttempt(
        state_hash=state_hash,
        nonce_hash=nonce_hash,
        client_id="google-test-client-id",
        redirect_uri="com.zwaxo.mobile:/oauth2redirect",
        code_challenge=code_challenge,
        code_challenge_method="S256",
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )


def test_google_login_attempt_can_be_created(db_session) -> None:
    attempt = create_attempt()

    db_session.add(attempt)
    db_session.commit()

    stored = db_session.scalar(
        select(GoogleLoginAttempt).where(
            GoogleLoginAttempt.state_hash == "a" * 64
        )
    )

    assert stored is not None
    assert stored.id is not None
    assert stored.client_id == "google-test-client-id"
    assert stored.code_challenge_method == "S256"
    assert stored.consumed_at is None


def test_google_login_attempt_stores_hashes_not_raw_values(
    db_session,
) -> None:
    state_hash = "d" * 64
    nonce_hash = "e" * 64

    attempt = create_attempt(
        state_hash=state_hash,
        nonce_hash=nonce_hash,
    )

    db_session.add(attempt)
    db_session.commit()

    stored = db_session.scalar(
        select(GoogleLoginAttempt).where(
            GoogleLoginAttempt.state_hash == state_hash
        )
    )

    assert stored is not None
    assert stored.state_hash == state_hash
    assert stored.nonce_hash == nonce_hash
    assert len(stored.state_hash) == 64
    assert len(stored.nonce_hash) == 64


def test_google_login_attempt_state_hash_must_be_unique(
    db_session,
) -> None:
    db_session.add(create_attempt())
    db_session.commit()

    db_session.add(
        create_attempt(
            nonce_hash="f" * 64,
        )
    )

    with pytest.raises(IntegrityError):
        db_session.commit()

    db_session.rollback()

    attempts = db_session.scalars(
        select(GoogleLoginAttempt)
    ).all()

    assert len(attempts) == 1


def test_google_login_attempt_can_be_marked_consumed(
    db_session,
) -> None:
    attempt = create_attempt()

    db_session.add(attempt)
    db_session.commit()

    consumed_at = datetime.now(UTC)

    attempt.consumed_at = consumed_at
    db_session.commit()

    stored = db_session.get(GoogleLoginAttempt, attempt.id)

    assert stored is not None
    assert stored.consumed_at is not None


def test_google_login_attempt_can_have_expired_timestamp(
    db_session,
) -> None:
    attempt = create_attempt()
    attempt.expires_at = datetime.now(UTC) - timedelta(minutes=1)

    db_session.add(attempt)
    db_session.commit()

    stored = db_session.get(GoogleLoginAttempt, attempt.id)

    assert stored is not None
    assert stored.expires_at is not None

    stored_expiration = stored.expires_at

    if stored_expiration.tzinfo is None:
        stored_expiration = stored_expiration.replace(tzinfo=UTC)

    assert stored_expiration < datetime.now(UTC)


def test_google_login_attempt_rejects_non_s256_pkce_method(
    db_session,
) -> None:
    attempt = create_attempt()
    attempt.code_challenge_method = "plain"

    db_session.add(attempt)

    with pytest.raises(IntegrityError):
        db_session.commit()

    db_session.rollback()

    assert db_session.scalar(
        select(GoogleLoginAttempt)
    ) is None


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("state_hash", "a" * 63),
        ("state_hash", "a" * 65),
        ("nonce_hash", "b" * 63),
        ("nonce_hash", "b" * 65),
        ("code_challenge", "c" * 42),
        ("code_challenge", "c" * 44),
    ],
)
def test_google_login_attempt_rejects_invalid_security_field_lengths(
    db_session,
    field: str,
    value: str,
) -> None:
    attempt = create_attempt()
    setattr(attempt, field, value)

    db_session.add(attempt)

    with pytest.raises(IntegrityError):
        db_session.commit()

    db_session.rollback()

    assert db_session.scalar(
        select(GoogleLoginAttempt)
    ) is None


def test_google_login_attempt_accepts_exact_security_field_lengths(
    db_session,
) -> None:
    attempt = create_attempt(
        state_hash="d" * 64,
        nonce_hash="e" * 64,
        code_challenge="f" * 43,
    )

    db_session.add(attempt)
    db_session.commit()

    stored = db_session.scalar(
        select(GoogleLoginAttempt).where(
            GoogleLoginAttempt.state_hash == "d" * 64
        )
    )

    assert stored is not None
    assert len(stored.state_hash) == 64
    assert len(stored.nonce_hash) == 64
    assert len(stored.code_challenge) == 43
