
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.config import get_settings
from zwaxo.database.models import Base
from zwaxo.identity.login_rate_limit import LoginRateLimitBucket
from zwaxo.identity.login_rate_limiter import (
    ACCOUNT_ATTEMPT_LIMIT,
    BLOCK_DURATION,
    IP_ATTEMPT_LIMIT,
    WINDOW_DURATION,
    LoginRateLimitExceeded,
    _key_hash,
    check_login_rate_limit,
    clear_login_rate_limits,
    record_login_failure,
)


@pytest.fixture
def db_session(monkeypatch):
    monkeypatch.setenv(
        "ZWAXO_LOGIN_RATE_LIMIT_HMAC_SECRET",
        "test-only-secret-for-login-rate-limiter-tests",
    )
    get_settings.cache_clear()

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

    try:
        with test_session_factory() as session:
            yield session
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()
        get_settings.cache_clear()


def get_buckets(db_session: Session):
    return list(
        db_session.scalars(
            select(LoginRateLimitBucket).order_by(
                LoginRateLimitBucket.scope
            )
        ).all()
    )


def test_failure_creates_account_and_ip_buckets(db_session):
    record_login_failure(
        db_session,
        identifier="Test_User",
        ip_address="192.0.2.10",
    )
    db_session.commit()

    buckets = get_buckets(db_session)

    assert len(buckets) == 2
    assert {bucket.scope for bucket in buckets} == {"account", "ip"}
    assert all(bucket.attempts == 1 for bucket in buckets)


def test_identifiers_are_normalized_before_hashing(db_session):
    expected_hash = _key_hash("account", "test_user")

    record_login_failure(
        db_session,
        identifier=" Test_User ",
        ip_address=None,
    )
    db_session.commit()

    bucket = db_session.scalar(
        select(LoginRateLimitBucket).where(
            LoginRateLimitBucket.scope == "account"
        )
    )

    assert bucket is not None
    assert bucket.key_hash == expected_hash


def test_raw_identifiers_are_not_stored(db_session):
    identifier = "private@example.com"
    ip_address = "192.0.2.20"

    record_login_failure(
        db_session,
        identifier=identifier,
        ip_address=ip_address,
    )
    db_session.commit()

    buckets = get_buckets(db_session)

    assert all(
        identifier not in bucket.key_hash
        and ip_address not in bucket.key_hash
        for bucket in buckets
    )


def test_account_attempts_increment(db_session):
    for _ in range(3):
        record_login_failure(
            db_session,
            identifier="test_user",
            ip_address=None,
        )

    db_session.commit()

    bucket = db_session.scalar(
        select(LoginRateLimitBucket).where(
            LoginRateLimitBucket.scope == "account"
        )
    )

    assert bucket is not None
    assert bucket.attempts == 3


def test_account_limit_blocks_after_configured_failures(db_session):
    for _ in range(ACCOUNT_ATTEMPT_LIMIT):
        record_login_failure(
            db_session,
            identifier="test_user",
            ip_address=None,
        )

    db_session.commit()

    with pytest.raises(LoginRateLimitExceeded) as exc_info:
        check_login_rate_limit(
            db_session,
            identifier="test_user",
            ip_address=None,
        )

    assert 1 <= exc_info.value.retry_after <= int(
        BLOCK_DURATION.total_seconds()
    )


def test_ip_limit_blocks_requests_from_same_ip(db_session):
    for index in range(IP_ATTEMPT_LIMIT):
        record_login_failure(
            db_session,
            identifier=f"user_{index}",
            ip_address="192.0.2.30",
        )

    db_session.commit()

    with pytest.raises(LoginRateLimitExceeded):
        check_login_rate_limit(
            db_session,
            identifier="another_user",
            ip_address="192.0.2.30",
        )


def test_expired_window_resets_attempt_counter(db_session):
    old_time = (
        datetime.now(UTC)
        - WINDOW_DURATION
        - timedelta(seconds=1)
    )

    record_login_failure(
        db_session,
        identifier="test_user",
        ip_address=None,
        now=old_time,
    )
    db_session.commit()

    record_login_failure(
        db_session,
        identifier="test_user",
        ip_address=None,
    )
    db_session.commit()

    bucket = db_session.scalar(
        select(LoginRateLimitBucket).where(
            LoginRateLimitBucket.scope == "account"
        )
    )

    assert bucket is not None
    assert bucket.attempts == 1


def test_expired_block_does_not_reject_request(db_session):
    now = datetime.now(UTC)

    record_login_failure(
        db_session,
        identifier="test_user",
        ip_address=None,
        now=now - WINDOW_DURATION - timedelta(seconds=1),
    )
    db_session.commit()

    check_login_rate_limit(
        db_session,
        identifier="test_user",
        ip_address=None,
        now=now,
    )


def test_success_clears_only_account_bucket(db_session):
    record_login_failure(
        db_session,
        identifier="test_user",
        ip_address="192.0.2.40",
    )
    db_session.commit()

    clear_login_rate_limits(
        db_session,
        identifier="test_user",
        ip_address="192.0.2.40",
    )
    db_session.commit()

    buckets = get_buckets(db_session)

    assert len(buckets) == 1
    assert buckets[0].scope == "ip"


def test_missing_ip_still_protects_account(db_session):
    record_login_failure(
        db_session,
        identifier="test_user",
        ip_address=None,
    )
    db_session.commit()

    buckets = get_buckets(db_session)

    assert len(buckets) == 1
    assert buckets[0].scope == "account"


def test_different_accounts_have_independent_account_buckets(db_session):
    record_login_failure(
        db_session,
        identifier="first_user",
        ip_address=None,
    )
    record_login_failure(
        db_session,
        identifier="second_user",
        ip_address=None,
    )
    db_session.commit()

    buckets = get_buckets(db_session)

    assert len(buckets) == 2
    assert all(bucket.attempts == 1 for bucket in buckets)
