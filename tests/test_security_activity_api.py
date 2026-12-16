
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.main import app
from zwaxo.database.dependencies import get_db
from zwaxo.database.models import Base, UserSecurityEvent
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
            "username": "activity_user",
            "email": "activity@example.com",
            "password": "Strong-Password-123!",
            "display_name": "Activity User",
        },
    )

    assert response.status_code == 201
    return response.json()


def login_user(
    api_client: TestClient,
    identifier: str = "activity_user",
    device_name: str = "Test Device",
) -> str:
    response = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": identifier,
            "password": "Strong-Password-123!",
            "device_name": device_name,
        },
    )

    assert response.status_code == 200
    return response.json()["access_token"]


def bearer_headers(access_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {access_token}"}


def get_user_events(
    db_session: Session,
    username: str = "activity_user",
) -> list[UserSecurityEvent]:
    return list(
        db_session.scalars(
            select(UserSecurityEvent)
            .join(User)
            .where(User.username == username)
            .order_by(
                UserSecurityEvent.created_at,
                UserSecurityEvent.id,
            )
        ).all()
    )


def test_security_activity_returns_authenticated_users_events(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    access_token = login_user(
        api_client,
        device_name="Activity Desktop",
    )

    response = api_client.get(
        "/v1/auth/security/activity",
        headers=bearer_headers(access_token),
    )

    assert response.status_code == 200

    data = response.json()

    assert data["limit"] == 20
    assert data["offset"] == 0
    assert data["has_more"] is False

    assert len(data["events"]) == 1

    event = data["events"][0]

    assert event["event_type"] == "login_succeeded"
    assert event["device_name"] == "Activity Desktop"
    assert event["created_at"]
    assert event["id"]


def test_security_activity_requires_authentication(
    api_client: TestClient,
) -> None:
    response = api_client.get(
        "/v1/auth/security/activity",
    )

    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


def test_security_activity_rejects_invalid_token(
    api_client: TestClient,
) -> None:
    response = api_client.get(
        "/v1/auth/security/activity",
        headers=bearer_headers("invalid-token"),
    )

    assert response.status_code == 401


def test_security_activity_rejects_expired_session(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    access_token = login_user(api_client)

    user_session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(access_token)
        )
    )

    assert user_session is not None

    user_session.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db_session.commit()

    response = api_client.get(
        "/v1/auth/security/activity",
        headers=bearer_headers(access_token),
    )

    assert response.status_code == 401


def test_security_activity_rejects_revoked_session(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    access_token = login_user(api_client)

    user_session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(access_token)
        )
    )

    assert user_session is not None

    user_session.revoked_at = datetime.now(UTC)
    db_session.commit()

    response = api_client.get(
        "/v1/auth/security/activity",
        headers=bearer_headers(access_token),
    )

    assert response.status_code == 401


def test_security_activity_supports_pagination(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    access_token = login_user(api_client)

    for _ in range(4):
        response = api_client.post(
            "/v1/auth/login",
            json={
                "identifier": "activity_user",
                "password": "Wrong-Password-123!",
                "device_name": "Failed Login Device",
            },
        )

        assert response.status_code == 401

    headers = bearer_headers(access_token)

    first_response = api_client.get(
        "/v1/auth/security/activity?limit=2&offset=0",
        headers=headers,
    )

    second_response = api_client.get(
        "/v1/auth/security/activity?limit=2&offset=2",
        headers=headers,
    )

    assert first_response.status_code == 200
    assert second_response.status_code == 200

    first_page = first_response.json()
    second_page = second_response.json()

    assert len(first_page["events"]) == 2
    assert first_page["has_more"] is True

    assert len(second_page["events"]) == 2
    assert second_page["has_more"] is True

    first_ids = {
        event["id"] for event in first_page["events"]
    }
    second_ids = {
        event["id"] for event in second_page["events"]
    }

    assert first_ids.isdisjoint(second_ids)


def test_security_activity_returns_newest_events_first(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    access_token = login_user(api_client)

    events = get_user_events(db_session)

    assert len(events) == 1

    oldest_event = events[0]
    oldest_event.created_at = datetime(
        2026, 12, 15, 10, 0, tzinfo=UTC
    )
    db_session.commit()

    for index in range(3):
        db_session.add(
            UserSecurityEvent(
                user_id=oldest_event.user_id,
                event_type="login_failed",
                device_name=f"Test Device {index}",
                ip_address="192.0.2.10",
                created_at=datetime(
                    2026,
                    12,
                    16,
                    10 + index,
                    0,
                    tzinfo=UTC,
                ),
            )
        )

    db_session.commit()

    response = api_client.get(
        "/v1/auth/security/activity",
        headers=bearer_headers(access_token),
    )

    assert response.status_code == 200

    returned_events = response.json()["events"]

    assert len(returned_events) == 4
    assert returned_events[0]["device_name"] == "Test Device 2"
    assert returned_events[1]["device_name"] == "Test Device 1"
    assert returned_events[2]["device_name"] == "Test Device 0"
    assert returned_events[3]["event_type"] == "login_succeeded"


def test_security_activity_does_not_expose_sensitive_fields(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    access_token = login_user(api_client)

    response = api_client.get(
        "/v1/auth/security/activity",
        headers=bearer_headers(access_token),
    )

    assert response.status_code == 200

    response_text = response.text.lower()

    assert "ip_address" not in response_text
    assert "192.0.2." not in response_text
    assert "token_hash" not in response_text
    assert "access_token" not in response_text
    assert "password_hash" not in response_text
    assert "$argon2id$" not in response_text

    event = response.json()["events"][0]

    assert set(event.keys()) == {
        "id",
        "event_type",
        "device_name",
        "created_at",
    }


def test_security_activity_isolated_between_users(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    first_user_token = login_user(api_client)

    second_user_response = api_client.post(
        "/v1/auth/register",
        json={
            "username": "another_user",
            "email": "another@example.com",
            "password": "Strong-Password-123!",
            "display_name": "Another User",
        },
    )

    assert second_user_response.status_code == 201

    second_user_token = login_user(
        api_client,
        identifier="another_user",
        device_name="Second User Device",
    )

    first_user_response = api_client.get(
        "/v1/auth/security/activity",
        headers=bearer_headers(first_user_token),
    )

    second_user_activity = api_client.get(
        "/v1/auth/security/activity",
        headers=bearer_headers(second_user_token),
    )

    assert first_user_response.status_code == 200
    assert second_user_activity.status_code == 200

    first_events = first_user_response.json()["events"]
    second_events = second_user_activity.json()["events"]

    assert len(first_events) == 1
    assert first_events[0]["device_name"] == "Test Device"

    assert len(second_events) == 1
    assert second_events[0]["device_name"] == "Second User Device"


@pytest.mark.parametrize(
    ("query", "expected_status"),
    [
        ("?limit=0", 422),
        ("?limit=101", 422),
        ("?offset=-1", 422),
        ("?offset=10001", 422),
    ],
)
def test_security_activity_rejects_invalid_pagination(
    api_client: TestClient,
    registered_user: dict,
    query: str,
    expected_status: int,
) -> None:
    access_token = login_user(api_client)

    response = api_client.get(
        f"/v1/auth/security/activity{query}",
        headers=bearer_headers(access_token),
    )

    assert response.status_code == expected_status


def test_security_activity_supports_custom_limit(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    access_token = login_user(api_client)

    response = api_client.get(
        "/v1/auth/security/activity?limit=5&offset=0",
        headers=bearer_headers(access_token),
    )

    assert response.status_code == 200

    data = response.json()

    assert data["limit"] == 5
    assert data["offset"] == 0
    assert len(data["events"]) == 1
    assert data["has_more"] is False
