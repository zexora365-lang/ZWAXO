
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.main import app
from zwaxo.database.dependencies import get_db
from zwaxo.database.models import Base


@pytest.fixture
def api_client():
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

    def override_get_db():
        with test_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as client:
        yield client

    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def registration_payload(
    username: str = "test_user",
    email: str = "test@example.com",
) -> dict[str, str]:
    return {
        "username": username,
        "email": email,
        "password": "Strong-Password-123!",
        "display_name": "Test User",
    }


def test_registration_endpoint_creates_account(
    api_client: TestClient,
) -> None:
    response = api_client.post(
        "/v1/auth/register",
        json=registration_payload(),
    )

    assert response.status_code == 201

    data = response.json()

    assert data["username"] == "test_user"
    assert data["email"] == "test@example.com"
    assert data["display_name"] == "Test User"
    assert data["is_active"] is True
    assert "id" in data


def test_registration_endpoint_rejects_duplicate_username(
    api_client: TestClient,
) -> None:
    first_response = api_client.post(
        "/v1/auth/register",
        json=registration_payload(),
    )

    second_response = api_client.post(
        "/v1/auth/register",
        json=registration_payload(
            email="another@example.com",
        ),
    )

    assert first_response.status_code == 201
    assert second_response.status_code == 409


def test_registration_endpoint_rejects_duplicate_email(
    api_client: TestClient,
) -> None:
    first_response = api_client.post(
        "/v1/auth/register",
        json=registration_payload(),
    )

    second_response = api_client.post(
        "/v1/auth/register",
        json=registration_payload(
            username="another_user",
        ),
    )

    assert first_response.status_code == 201
    assert second_response.status_code == 409


def test_registration_endpoint_validates_invalid_input(
    api_client: TestClient,
) -> None:
    payload = registration_payload()
    payload["password"] = "short"

    response = api_client.post(
        "/v1/auth/register",
        json=payload,
    )

    assert response.status_code == 422


def test_registration_endpoint_never_exposes_password(
    api_client: TestClient,
) -> None:
    response = api_client.post(
        "/v1/auth/register",
        json=registration_payload(),
    )

    assert response.status_code == 201

    response_data = response.json()
    response_text = response.text.lower()

    assert "password" not in response_data
    assert "password_hash" not in response_data
    assert "strong-password-123!" not in response_text
    assert "$argon2id$" not in response_text
