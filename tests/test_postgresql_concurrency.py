import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

import pytest
from sqlalchemy import create_engine, delete, inspect, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker
from zwaxo.core.config import get_settings
from zwaxo.identity.login_rate_limit import LoginRateLimitBucket
from zwaxo.identity.login_rate_limiter import (
    GOOGLE_COMPLETE_ATTEMPT_LIMIT,
    GOOGLE_START_ATTEMPT_LIMIT,
    _key_hash,
    consume_google_login_rate_limit,
    record_login_failure,
)


@pytest.fixture
def postgres_database():
    database_url = os.environ.get(
        "ZWAXO_POSTGRES_CONCURRENCY_TEST_URL"
    )

    if not database_url:
        pytest.skip(
            "Set ZWAXO_POSTGRES_CONCURRENCY_TEST_URL "
            "to run PostgreSQL concurrency tests."
        )

    url = make_url(database_url)

    if not url.drivername.startswith("postgresql"):
        pytest.fail("Concurrency tests require PostgreSQL.")

    if url.database != "zwaxo_concurrency_test":
        pytest.fail(
            "Safety check failed: tests may only use "
            "zwaxo_concurrency_test."
        )

    engine = create_engine(
        url,
        pool_pre_ping=True,
        pool_size=12,
        max_overflow=4,
    )

    if not inspect(engine).has_table("login_rate_limit_buckets"):
        engine.dispose()
        pytest.fail(
            "Rate-limit table is missing. "
            "Run Alembic migrations on the test database first."
        )

    factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )

    try:
        yield factory
    finally:
        engine.dispose()


@pytest.fixture
def test_hmac_secret(monkeypatch):
    monkeypatch.setenv(
        "ZWAXO_LOGIN_RATE_LIMIT_HMAC_SECRET",
        "zwaxo-postgresql-concurrency-test-secret-only",
    )
    get_settings.cache_clear()

    yield

    get_settings.cache_clear()


def delete_test_bucket(factory, scope, key_hash):
    with factory() as db:
        db.execute(
            delete(LoginRateLimitBucket).where(
                LoginRateLimitBucket.scope == scope,
                LoginRateLimitBucket.key_hash == key_hash,
            )
        )
        db.commit()


def test_postgresql_concurrent_password_failures_have_no_lost_updates(
    postgres_database,
    test_hmac_secret,
):
    factory = postgres_database
    identifier = f"pg-concurrency-{uuid.uuid4()}"
    key_hash = _key_hash("account", identifier.lower())

    worker_count = 12
    total_attempts = 36
    now = datetime.now(UTC)

    def record_one_failure():
        with factory() as db:
            record_login_failure(
                db,
                identifier=identifier,
                ip_address=None,
                now=now,
            )
            db.commit()

    try:
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            futures = [
                executor.submit(record_one_failure)
                for _ in range(total_attempts)
            ]

            for future in futures:
                future.result(timeout=60)

        with factory() as db:
            bucket = db.scalar(
                select(LoginRateLimitBucket).where(
                    LoginRateLimitBucket.scope == "account",
                    LoginRateLimitBucket.key_hash == key_hash,
                )
            )

            assert bucket is not None
            assert bucket.attempts == total_attempts
            assert bucket.blocked_until is not None

    finally:
        delete_test_bucket(factory, "account", key_hash)


@pytest.mark.parametrize(
    ("scope", "attempt_limit"),
    [
        ("google_start", GOOGLE_START_ATTEMPT_LIMIT),
        ("google_complete", GOOGLE_COMPLETE_ATTEMPT_LIMIT),
    ],
)
def test_postgresql_concurrent_google_rate_limit_is_atomic(
    postgres_database,
    test_hmac_secret,
    scope,
    attempt_limit,
):
    factory = postgres_database
    ip_address = f"pg-concurrency-{uuid.uuid4()}"
    key_hash = _key_hash(scope, ip_address)

    worker_count = 12
    total_requests = 32

    def consume_one_request():
        with factory() as db:
            return consume_google_login_rate_limit(
                db,
                scope=scope,
                ip_address=ip_address,
            )

    try:
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            futures = [
                executor.submit(consume_one_request)
                for _ in range(total_requests)
            ]

            retry_delays = [
                future.result(timeout=60)
                for future in futures
            ]

        admitted = sum(
            retry_after == 0 for retry_after in retry_delays
        )
        rejected = sum(
            retry_after > 0 for retry_after in retry_delays
        )

        assert admitted == attempt_limit - 1
        assert rejected == total_requests - attempt_limit + 1

        with factory() as db:
            bucket = db.scalar(
                select(LoginRateLimitBucket).where(
                    LoginRateLimitBucket.scope == scope,
                    LoginRateLimitBucket.key_hash == key_hash,
                )
            )

            assert bucket is not None
            assert bucket.attempts == attempt_limit
            assert bucket.blocked_until is not None

    finally:
        delete_test_bucket(factory, scope, key_hash)
