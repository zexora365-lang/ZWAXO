import base64
import hashlib
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.config import Settings
from zwaxo.database.models import Base, GoogleLoginAttempt
from zwaxo.identity import google_login_attempt_service as service
from zwaxo.identity.google_login_attempt_service import (
    GoogleLoginAttemptError,
    consume_google_login_attempt,
    create_google_login_attempt,
    hash_google_nonce_claim,
)

CLIENT_ID = "test-google-client-id"
OTHER_CLIENT_ID = "other-google-client-id"
REDIRECT_URI = "com.zwaxo.mobile:/oauth2redirect"
OTHER_REDIRECT_URI = "https://example.com/google/callback"
CODE_VERIFIER = "A" * 43


def create_challenge(verifier: str = CODE_VERIFIER) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()

    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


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
        google_oauth_client_ids=f"{CLIENT_ID},{OTHER_CLIENT_ID}",
        google_oauth_redirect_uris=(f"{REDIRECT_URI},{OTHER_REDIRECT_URI}"),
        google_oauth_client_redirect_pairs=(
            '{"test-google-client-id":["com.zwaxo.mobile:/oauth2redirect"],'
            '"other-google-client-id":["https://example.com/google/callback"]}'
        ),
        google_login_attempt_expire_seconds=300,
    )

    monkeypatch.setattr(
        service,
        "get_settings",
        lambda: settings,
    )

    return settings


def create_test_attempt(db_session):
    return create_google_login_attempt(
        db_session,
        client_id=CLIENT_ID,
        redirect_uri=REDIRECT_URI,
        code_challenge=create_challenge(),
    )


def test_create_attempt_generates_random_state_and_nonce(
    db_session,
    configured_settings,
):
    attempt = create_test_attempt(db_session)

    assert len(attempt.state) >= 40
    assert len(attempt.nonce) >= 40
    assert attempt.state != attempt.nonce


def test_create_attempt_stores_only_state_and_nonce_hashes(
    db_session,
    configured_settings,
):
    attempt = create_test_attempt(db_session)

    stored = db_session.get(
        GoogleLoginAttempt,
        attempt.attempt_id,
    )

    assert stored is not None
    assert stored.state_hash == hashlib.sha256(attempt.state.encode()).hexdigest()
    assert stored.nonce_hash == hashlib.sha256(attempt.nonce.encode()).hexdigest()

    assert stored.state_hash != attempt.state
    assert stored.nonce_hash != attempt.nonce


def test_create_attempt_uses_configured_expiration(
    db_session,
    configured_settings,
):
    before = datetime.now(UTC)

    attempt = create_test_attempt(db_session)

    after = datetime.now(UTC)

    assert before + timedelta(seconds=300) <= attempt.expires_at
    assert attempt.expires_at <= after + timedelta(seconds=300)


@pytest.mark.parametrize(
    "client_id,redirect_uri",
    [
        ("unapproved-client", REDIRECT_URI),
        (CLIENT_ID, "https://attacker.example/callback"),
        ("", REDIRECT_URI),
        (CLIENT_ID, ""),
        (CLIENT_ID, OTHER_REDIRECT_URI),
        (OTHER_CLIENT_ID, REDIRECT_URI),
    ],
)
def test_create_attempt_rejects_unapproved_client_or_redirect(
    db_session,
    configured_settings,
    client_id,
    redirect_uri,
):
    with pytest.raises(GoogleLoginAttemptError):
        create_google_login_attempt(
            db_session,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=create_challenge(),
        )

    assert db_session.scalars(select(GoogleLoginAttempt)).all() == []


@pytest.mark.parametrize(
    "challenge",
    [
        "",
        "plain-text-challenge",
        "x" * 42,
        "x" * 44,
        "x" * 43 + "=",
    ],
)
def test_create_attempt_rejects_invalid_pkce_challenge(
    db_session,
    configured_settings,
    challenge,
):
    with pytest.raises(GoogleLoginAttemptError):
        create_google_login_attempt(
            db_session,
            client_id=CLIENT_ID,
            redirect_uri=REDIRECT_URI,
            code_challenge=challenge,
        )


def test_consume_attempt_returns_trusted_data_once(
    db_session,
    configured_settings,
):
    created = create_test_attempt(db_session)

    consumed = consume_google_login_attempt(
        db_session,
        state=created.state,
        client_id=CLIENT_ID,
        redirect_uri=REDIRECT_URI,
        code_verifier=CODE_VERIFIER,
    )

    assert consumed.attempt_id == created.attempt_id
    assert consumed.client_id == CLIENT_ID
    assert consumed.redirect_uri == REDIRECT_URI
    assert consumed.nonce_hash == hashlib.sha256(created.nonce.encode()).hexdigest()
    assert consumed.consumed_at is not None


def test_consumed_attempt_cannot_be_reused(
    db_session,
    configured_settings,
):
    created = create_test_attempt(db_session)

    consume_google_login_attempt(
        db_session,
        state=created.state,
        client_id=CLIENT_ID,
        redirect_uri=REDIRECT_URI,
        code_verifier=CODE_VERIFIER,
    )

    with pytest.raises(GoogleLoginAttemptError):
        consume_google_login_attempt(
            db_session,
            state=created.state,
            client_id=CLIENT_ID,
            redirect_uri=REDIRECT_URI,
            code_verifier=CODE_VERIFIER,
        )


def test_consume_attempt_rejects_unknown_state(
    db_session,
    configured_settings,
):
    with pytest.raises(GoogleLoginAttemptError):
        consume_google_login_attempt(
            db_session,
            state="unknown-state-value",
            client_id=CLIENT_ID,
            redirect_uri=REDIRECT_URI,
            code_verifier=CODE_VERIFIER,
        )


@pytest.mark.parametrize(
    "client_id,redirect_uri",
    [
        ("another-client", REDIRECT_URI),
        (CLIENT_ID, "https://attacker.example/callback"),
        (OTHER_CLIENT_ID, REDIRECT_URI),
        (CLIENT_ID, OTHER_REDIRECT_URI),
    ],
)
def test_consume_attempt_rejects_client_or_redirect_mismatch(
    db_session,
    configured_settings,
    client_id,
    redirect_uri,
):
    created = create_test_attempt(db_session)

    with pytest.raises(GoogleLoginAttemptError):
        consume_google_login_attempt(
            db_session,
            state=created.state,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_verifier=CODE_VERIFIER,
        )

    stored = db_session.get(
        GoogleLoginAttempt,
        created.attempt_id,
    )

    assert stored is not None
    assert stored.consumed_at is None


def test_consume_attempt_rejects_wrong_pkce_verifier(
    db_session,
    configured_settings,
):
    created = create_test_attempt(db_session)

    with pytest.raises(GoogleLoginAttemptError):
        consume_google_login_attempt(
            db_session,
            state=created.state,
            client_id=CLIENT_ID,
            redirect_uri=REDIRECT_URI,
            code_verifier="B" * 43,
        )

    stored = db_session.get(
        GoogleLoginAttempt,
        created.attempt_id,
    )

    assert stored is not None
    assert stored.consumed_at is None


@pytest.mark.parametrize(
    "verifier",
    [
        "",
        "short",
        "invalid verifier with spaces",
        "x" * 129,
    ],
)
def test_consume_attempt_rejects_invalid_verifier_format(
    db_session,
    configured_settings,
    verifier,
):
    created = create_test_attempt(db_session)

    with pytest.raises(GoogleLoginAttemptError):
        consume_google_login_attempt(
            db_session,
            state=created.state,
            client_id=CLIENT_ID,
            redirect_uri=REDIRECT_URI,
            code_verifier=verifier,
        )

    assert (
        db_session.get(
            GoogleLoginAttempt,
            created.attempt_id,
        ).consumed_at
        is None
    )


def test_consume_attempt_rejects_expired_attempt(
    db_session,
    configured_settings,
):
    created = create_test_attempt(db_session)

    stored = db_session.get(
        GoogleLoginAttempt,
        created.attempt_id,
    )

    assert stored is not None

    stored.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db_session.commit()

    with pytest.raises(GoogleLoginAttemptError):
        consume_google_login_attempt(
            db_session,
            state=created.state,
            client_id=CLIENT_ID,
            redirect_uri=REDIRECT_URI,
            code_verifier=CODE_VERIFIER,
        )


def test_nonce_claim_hash_matches_stored_nonce_hash():
    nonce = "test-google-nonce"

    expected = hashlib.sha256(nonce.encode()).hexdigest()

    assert hash_google_nonce_claim(nonce) == expected


def test_nonce_hash_rejects_empty_nonce():
    with pytest.raises(GoogleLoginAttemptError):
        hash_google_nonce_claim("")
