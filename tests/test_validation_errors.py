
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.main import app
from zwaxo.database.dependencies import get_db
from zwaxo.database.models import Base


@pytest.fixture
def api_client() -> Generator[TestClient, None, None]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(bind=engine)

    factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    def override_get_db():
        with factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def assert_safe_validation_response(
    response,
    sensitive_values: list[str],
) -> None:
    assert response.status_code == 422

    data = response.json()

    assert "detail" in data
    assert isinstance(data["detail"], list)
    assert data["detail"]

    for error in data["detail"]:
        assert set(error).issubset({"loc", "msg", "type"})
        assert "loc" in error
        assert "msg" in error
        assert "input" not in error
        assert "ctx" not in error

    response_text = response.text.lower()

    for value in sensitive_values:
        assert value.lower() not in response_text


def test_registration_validation_does_not_expose_password(
    api_client: TestClient,
) -> None:
    secret_password = "Short-Secret-Password"

    response = api_client.post(
        "/v1/auth/register",
        json={
            "username": "validation_user",
            "email": "validation@example.com",
            "password": secret_password,
            "display_name": "Validation User",
        },
    )

    assert_safe_validation_response(
        response,
        [
            secret_password,
            "validation@example.com",
        ],
    )


def test_registration_validation_does_not_expose_invalid_email(
    api_client: TestClient,
) -> None:
    invalid_email = "private-invalid-email-value"

    response = api_client.post(
        "/v1/auth/register",
        json={
            "username": "validation_user",
            "email": invalid_email,
            "password": "Strong-Password-123!",
            "display_name": "Validation User",
        },
    )

    assert_safe_validation_response(
        response,
        [
            invalid_email,
            "Strong-Password-123!",
        ],
    )


def test_login_validation_does_not_expose_password(
    api_client: TestClient,
) -> None:
    secret_password = "Sensitive-Password-123!"

    response = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": "validation_user",
            "password": [secret_password],
        },
    )

    assert_safe_validation_response(
        response,
        [secret_password],
    )


def test_login_validation_does_not_expose_identifier(
    api_client: TestClient,
) -> None:
    private_identifier = "private-validation-identifier"

    response = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": [private_identifier],
            "password": "Strong-Password-123!",
        },
    )

    assert_safe_validation_response(
        response,
        [
            private_identifier,
            "Strong-Password-123!",
        ],
    )


def test_missing_registration_fields_return_safe_errors(
    api_client: TestClient,
) -> None:
    response = api_client.post(
        "/v1/auth/register",
        json={},
    )

    assert_safe_validation_response(
        response,
        [],
    )


def test_malformed_json_returns_safe_validation_error(
    api_client: TestClient,
) -> None:
    response = api_client.post(
        "/v1/auth/login",
        content='{"identifier": "test", "password": ',
        headers={"Content-Type": "application/json"},
    )

    assert_safe_validation_response(
        response,
        [],
    )
