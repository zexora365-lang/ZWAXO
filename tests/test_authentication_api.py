
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.main import app
from zwaxo.database.dependencies import get_db
from zwaxo.database.models import Base
from zwaxo.identity.session import UserSession
from zwaxo.identity.tokens import hash_access_token
from zwaxo.identity.user import User


@pytest.fixture
def test_session_factory():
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

    def override_get_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    yield session_factory

    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def api_client(
    test_session_factory,
) -> Generator[TestClient, None, None]:
    with TestClient(app) as client:
        yield client


@pytest.fixture
def db_session(
    test_session_factory,
) -> Generator[Session, None, None]:
    with test_session_factory() as session:
        yield session


@pytest.fixture
def registered_user(api_client: TestClient) -> dict:
    response = api_client.post(
        "/v1/auth/register",
        json={
            "username": "test_user",
            "email": "test@example.com",
            "password": "Strong-Password-123!",
            "display_name": "Test User",
        },
    )

    assert response.status_code == 201
    return response.json()


def login_payload(
    identifier: str = "test_user",
) -> dict[str, str]:
    return {
        "identifier": identifier,
        "password": "Strong-Password-123!",
        "device_name": "Test Device",
    }


def test_login_with_username_succeeds(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    response = api_client.post(
        "/v1/auth/login",
        json=login_payload(),
    )

    assert response.status_code == 200

    data = response.json()

    assert data["token_type"] == "bearer"
    assert data["access_token"]
    assert data["expires_in"] > 0
    assert data["user"]["username"] == "test_user"


def test_login_with_email_succeeds(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    response = api_client.post(
        "/v1/auth/login",
        json=login_payload("test@example.com"),
    )

    assert response.status_code == 200
    assert response.json()["user"]["email"] == "test@example.com"


def test_login_with_invalid_password_is_rejected(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    response = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": "test_user",
            "password": "Wrong-Password-123!",
        },
    )

    assert response.status_code == 401


def test_login_with_unknown_user_is_rejected(
    api_client: TestClient,
) -> None:
    response = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": "unknown_user",
            "password": "Strong-Password-123!",
        },
    )

    assert response.status_code == 401


def test_login_creates_hashed_database_session(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    response = api_client.post(
        "/v1/auth/login",
        json=login_payload(),
    )

    assert response.status_code == 200

    access_token = response.json()["access_token"]

    session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(access_token)
        )
    )

    assert session is not None
    assert session.token_hash != access_token
    assert session.device_name == "Test Device"
    assert session.expires_at is not None
    assert session.revoked_at is None


def test_login_response_never_exposes_password_hash(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    response = api_client.post(
        "/v1/auth/login",
        json=login_payload(),
    )

    assert response.status_code == 200

    response_data = response.json()
    response_text = response.text.lower()

    assert "password" not in response_data["user"]
    assert "password_hash" not in response_text
    assert "strong-password-123!" not in response_text
    assert "$argon2id$" not in response_text


def test_authenticated_user_endpoint_accepts_valid_token(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    login_response = api_client.post(
        "/v1/auth/login",
        json=login_payload(),
    )

    access_token = login_response.json()["access_token"]

    response = api_client.get(
        "/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert response.status_code == 200
    assert response.json()["username"] == "test_user"
    assert response.json()["email"] == "test@example.com"


def test_authenticated_user_endpoint_rejects_missing_token(
    api_client: TestClient,
) -> None:
    response = api_client.get("/v1/auth/me")

    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


def test_authenticated_user_endpoint_rejects_invalid_token(
    api_client: TestClient,
) -> None:
    response = api_client.get(
        "/v1/auth/me",
        headers={"Authorization": "Bearer invalid-token"},
    )

    assert response.status_code == 401


def test_authenticated_user_endpoint_rejects_expired_session(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    login_response = api_client.post(
        "/v1/auth/login",
        json=login_payload(),
    )

    access_token = login_response.json()["access_token"]

    session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(access_token)
        )
    )

    assert session is not None

    session.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db_session.commit()

    response = api_client.get(
        "/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert response.status_code == 401


def test_authenticated_user_endpoint_rejects_revoked_session(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    login_response = api_client.post(
        "/v1/auth/login",
        json=login_payload(),
    )

    access_token = login_response.json()["access_token"]

    session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(access_token)
        )
    )

    assert session is not None

    session.revoked_at = datetime.now(UTC)
    db_session.commit()

    response = api_client.get(
        "/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert response.status_code == 401


def test_login_rejects_inactive_account(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    user = db_session.scalar(
        select(User).where(User.username == "test_user")
    )

    assert user is not None

    user.is_active = False
    db_session.commit()

    response = api_client.post(
        "/v1/auth/login",
        json=login_payload(),
    )

    assert response.status_code == 401


def test_authenticated_endpoint_rejects_inactive_account(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    login_response = api_client.post(
        "/v1/auth/login",
        json=login_payload(),
    )

    access_token = login_response.json()["access_token"]

    user = db_session.scalar(
        select(User).where(User.username == "test_user")
    )

    assert user is not None

    user.is_active = False
    db_session.commit()

    response = api_client.get(
        "/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert response.status_code == 401
