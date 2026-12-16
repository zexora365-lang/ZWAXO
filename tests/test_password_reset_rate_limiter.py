
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.config import get_settings
from zwaxo.database.models import Base
from zwaxo.identity.password_reset_rate_limit import (
    PasswordResetRateLimitBucket,
)
from zwaxo.identity.password_reset_rate_limiter import (
    CONFIRM_IP_LIMIT,
    CONFIRM_WINDOW,
    REQUEST_EMAIL_LIMIT,
    REQUEST_IP_LIMIT,
    REQUEST_WINDOW,
    PasswordResetRateLimitExceeded,
    _key_hash,
    check_password_reset_confirmation_rate_limit,
    check_password_reset_request_rate_limit,
    record_password_reset_confirmation_attempt,
    record_password_reset_request,
)

TEST_SECRET = "test-only-password-reset-rate-limit-secret"


@pytest.fixture
def db_session(monkeypatch):
    monkeypatch.setenv(
        "ZWAXO_PASSWORD_RESET_RATE_LIMIT_HMAC_SECRET",
        TEST_SECRET,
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
            select(PasswordResetRateLimitBucket).order_by(
                PasswordResetRateLimitBucket.scope
            )
        ).all()
    )


def test_request_creates_email_and_ip_buckets(db_session):
    record_password_reset_request(
        db_session,
        email="person@example.com",
        ip_address="192.0.2.10",
    )
    db_session.commit()

    buckets = get_buckets(db_session)

    assert len(buckets) == 2
    assert {bucket.scope for bucket in buckets} == {
        "request_email",
        "request_ip",
    }
    assert all(bucket.attempts == 1 for bucket in buckets)


def test_email_is_normalized_before_hashing(db_session):
    expected_hash = _key_hash(
        "request_email",
        "person@example.com",
    )

    record_password_reset_request(
        db_session,
        email=" Person@Example.COM ",
        ip_address="192.0.2.11",
    )
    db_session.commit()

    bucket = db_session.scalar(
        select(PasswordResetRateLimitBucket).where(
            PasswordResetRateLimitBucket.scope == "request_email"
        )
    )

    assert bucket is not None
    assert bucket.key_hash == expected_hash


def test_ip_addresses_are_normalized_before_hashing(db_session):
    expected_hash = _key_hash(
        "request_ip",
        "2001:db8::1",
    )

    record_password_reset_request(
        db_session,
        email="person@example.com",
        ip_address="2001:0db8:0:0:0:0:0:1",
    )
    db_session.commit()

    bucket = db_session.scalar(
        select(PasswordResetRateLimitBucket).where(
            PasswordResetRateLimitBucket.scope == "request_ip"
        )
    )

    assert bucket is not None
    assert bucket.key_hash == expected_hash


def test_raw_email_and_ip_are_not_stored(db_session):
    email = "private@example.com"
    ip_address = "192.0.2.20"

    record_password_reset_request(
        db_session,
        email=email,
        ip_address=ip_address,
    )
    db_session.commit()

    buckets = get_buckets(db_session)

    assert all(
        email not in bucket.key_hash
        and ip_address not in bucket.key_hash
        for bucket in buckets
    )


def test_request_counters_increment(db_session):
    for _ in range(2):
        record_password_reset_request(
            db_session,
            email="person@example.com",
            ip_address="192.0.2.30",
        )

    db_session.commit()

    buckets = get_buckets(db_session)

    assert len(buckets) == 2
    assert all(bucket.attempts == 2 for bucket in buckets)


def test_email_request_limit_blocks_after_configured_attempts(
    db_session,
):
    for _ in range(REQUEST_EMAIL_LIMIT):
        record_password_reset_request(
            db_session,
            email="person@example.com",
            ip_address=f"192.0.2.{_ + 40}",
        )

    db_session.commit()

    with pytest.raises(PasswordResetRateLimitExceeded):
        check_password_reset_request_rate_limit(
            db_session,
            email="person@example.com",
            ip_address="192.0.2.50",
        )


def test_ip_request_limit_blocks_different_email_addresses(
    db_session,
):
    for index in range(REQUEST_IP_LIMIT):
        record_password_reset_request(
            db_session,
            email=f"person{index}@example.com",
            ip_address="192.0.2.60",
        )

    db_session.commit()

    with pytest.raises(PasswordResetRateLimitExceeded):
        check_password_reset_request_rate_limit(
            db_session,
            email="another@example.com",
            ip_address="192.0.2.60",
        )


def test_confirmation_limit_blocks_after_configured_attempts(
    db_session,
):
    for _ in range(CONFIRM_IP_LIMIT):
        record_password_reset_confirmation_attempt(
            db_session,
            ip_address="192.0.2.70",
        )

    db_session.commit()

    with pytest.raises(PasswordResetRateLimitExceeded):
        check_password_reset_confirmation_rate_limit(
            db_session,
            ip_address="192.0.2.70",
        )


def test_confirmation_attempts_use_independent_ip_bucket(db_session):
    record_password_reset_confirmation_attempt(
        db_session,
        ip_address="192.0.2.71",
    )
    db_session.commit()

    buckets = get_buckets(db_session)

    assert len(buckets) == 1
    assert buckets[0].scope == "confirm_ip"
    assert buckets[0].attempts == 1


def test_expired_request_window_resets_counter(db_session):
    old_time = (
        datetime.now(UTC)
        - REQUEST_WINDOW
        - timedelta(seconds=1)
    )

    record_password_reset_request(
        db_session,
        email="person@example.com",
        ip_address="192.0.2.80",
        now=old_time,
    )
    db_session.commit()

    record_password_reset_request(
        db_session,
        email="person@example.com",
        ip_address="192.0.2.80",
    )
    db_session.commit()

    buckets = get_buckets(db_session)

    assert all(bucket.attempts == 1 for bucket in buckets)


def test_expired_request_block_does_not_reject_request(db_session):
    now = datetime.now(UTC)

    old_time = now - REQUEST_WINDOW - timedelta(seconds=1)

    for _ in range(REQUEST_EMAIL_LIMIT):
        record_password_reset_request(
            db_session,
            email="person@example.com",
            ip_address="192.0.2.90",
            now=old_time,
        )

    db_session.commit()

    check_password_reset_request_rate_limit(
        db_session,
        email="person@example.com",
        ip_address="192.0.2.90",
        now=now,
    )


def test_expired_confirmation_block_does_not_reject_attempt(
    db_session,
):
    now = datetime.now(UTC)
    old_time = now - CONFIRM_WINDOW - timedelta(seconds=1)

    for _ in range(CONFIRM_IP_LIMIT):
        record_password_reset_confirmation_attempt(
            db_session,
            ip_address="192.0.2.91",
            now=old_time,
        )

    db_session.commit()

    check_password_reset_confirmation_rate_limit(
        db_session,
        ip_address="192.0.2.91",
        now=now,
    )


def test_different_emails_have_independent_request_buckets(db_session):
    record_password_reset_request(
        db_session,
        email="first@example.com",
        ip_address="192.0.2.100",
    )
    record_password_reset_request(
        db_session,
        email="second@example.com",
        ip_address="192.0.2.101",
    )
    db_session.commit()

    email_buckets = [
        bucket
        for bucket in get_buckets(db_session)
        if bucket.scope == "request_email"
    ]

    assert len(email_buckets) == 2
    assert all(bucket.attempts == 1 for bucket in email_buckets)


def test_request_and_confirmation_buckets_are_independent(db_session):
    record_password_reset_request(
        db_session,
        email="person@example.com",
        ip_address="192.0.2.110",
    )
    record_password_reset_confirmation_attempt(
        db_session,
        ip_address="192.0.2.110",
    )
    db_session.commit()

    buckets = get_buckets(db_session)

    assert {bucket.scope for bucket in buckets} == {
        "request_email",
        "request_ip",
        "confirm_ip",
    }


def test_missing_hmac_secret_fails_closed(db_session, monkeypatch):
    monkeypatch.delenv(
        "ZWAXO_PASSWORD_RESET_RATE_LIMIT_HMAC_SECRET",
        raising=False,
    )
    get_settings.cache_clear()

    with pytest.raises(RuntimeError, match="HMAC secret"):
        record_password_reset_request(
            db_session,
            email="person@example.com",
            ip_address="192.0.2.120",
        )


def test_configured_limits_match_security_policy():
    assert REQUEST_EMAIL_LIMIT == 3
    assert REQUEST_IP_LIMIT == 10
    assert CONFIRM_IP_LIMIT == 10
    assert REQUEST_WINDOW == timedelta(hours=1)
    assert CONFIRM_WINDOW == timedelta(minutes=15)
