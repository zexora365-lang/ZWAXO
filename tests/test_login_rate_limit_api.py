
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.config import get_settings
from zwaxo.core.main import app
from zwaxo.database.dependencies import get_db
from zwaxo.database.models import Base
from zwaxo.identity.login_rate_limit import LoginRateLimitBucket
from zwaxo.identity.session import UserSession


@pytest.fixture
def test_session_factory(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[sessionmaker, None, None]:
    monkeypatch.setenv(
        "ZWAXO_LOGIN_RATE_LIMIT_HMAC_SECRET",
        "test-only-secret-for-login-rate-limit-api-tests",
    )
    get_settings.cache_clear()

    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(bind=engine)

    test_factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    def override_get_db():
        with test_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    try:
        yield test_factory
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()
        get_settings.cache_clear()


@pytest.fixture
def api_client(
    test_session_factory: sessionmaker,
) -> Generator[TestClient, None, None]:
    with TestClient(app) as client:
        yield client


@pytest.fixture
def db_session(
    test_session_factory: sessionmaker,
) -> Generator[Session, None, None]:
    with test_session_factory() as session:
        yield session


def login_payload(
    identifier: str = "unknown_rate_limit_user",
) -> dict[str, str]:
    return {
        "identifier": identifier,
        "password": "Incorrect-Password-123!",
        "device_name": "Rate Limit Test Device",
    }


def test_login_rate_limit_returns_429_and_retry_after(
    api_client: TestClient,
    db_session: Session,
) -> None:
    # The account limit is eight failed attempts in the configured window.
    for attempt in range(8):
        response = api_client.post(
            "/v1/auth/login",
            json=login_payload(),
        )

        assert response.status_code == 401, (
            f"Attempt {attempt + 1} should return 401."
        )

    blocked_response = api_client.post(
        "/v1/auth/login",
        json=login_payload(),
    )

    assert blocked_response.status_code == 429
    assert blocked_response.json() == {
        "detail": "Too many login attempts. Please try again later."
    }

    retry_after = blocked_response.headers.get("Retry-After")

    assert retry_after is not None
    assert retry_after.isdigit()
    assert 1 <= int(retry_after) <= 60

    account_bucket = db_session.scalar(
        select(LoginRateLimitBucket).where(
            LoginRateLimitBucket.scope == "account"
        )
    )

    assert account_bucket is not None
    assert account_bucket.attempts == 8
    assert account_bucket.blocked_until is not None

    sessions = db_session.scalars(
        select(UserSession)
    ).all()

    assert sessions == []


def test_blocked_login_does_not_increment_failure_counter(
    api_client: TestClient,
    db_session: Session,
) -> None:
    for _ in range(8):
        response = api_client.post(
            "/v1/auth/login",
            json=login_payload(),
        )
        assert response.status_code == 401

    first_blocked_response = api_client.post(
        "/v1/auth/login",
        json=login_payload(),
    )

    assert first_blocked_response.status_code == 429

    account_bucket = db_session.scalar(
        select(LoginRateLimitBucket).where(
            LoginRateLimitBucket.scope == "account"
        )
    )

    assert account_bucket is not None
    attempts_before = account_bucket.attempts

    second_blocked_response = api_client.post(
        "/v1/auth/login",
        json=login_payload(),
    )

    assert second_blocked_response.status_code == 429

    db_session.refresh(account_bucket)

    assert account_bucket.attempts == attempts_before
    assert account_bucket.attempts == 8


def test_invalid_login_still_returns_generic_401(
    api_client: TestClient,
) -> None:
    response = api_client.post(
        "/v1/auth/login",
        json=login_payload(),
    )

    assert response.status_code == 401
    assert response.json() == {
        "detail": "Invalid username/email or password."
    }

    assert response.headers.get("www-authenticate") == "Bearer"
    assert response.headers.get("Retry-After") is None
