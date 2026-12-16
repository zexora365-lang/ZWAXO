
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from uuid import uuid4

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


def login_user(
    api_client: TestClient,
    identifier: str = "test_user",
    device_name: str = "Test Device",
) -> str:
    payload = login_payload(identifier)
    payload["device_name"] = device_name

    response = api_client.post(
        "/v1/auth/login",
        json=payload,
    )

    assert response.status_code == 200
    return response.json()["access_token"]


def bearer_headers(access_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {access_token}"}


def get_security_events(
    db_session: Session,
    username: str = "test_user",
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
    access_token = login_user(api_client)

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
    access_token = login_user(api_client)

    response = api_client.get(
        "/v1/auth/me",
        headers=bearer_headers(access_token),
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
        headers=bearer_headers("invalid-token"),
    )

    assert response.status_code == 401


def test_authenticated_user_endpoint_rejects_expired_session(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    access_token = login_user(api_client)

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
        headers=bearer_headers(access_token),
    )

    assert response.status_code == 401


def test_authenticated_user_endpoint_rejects_revoked_session(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    access_token = login_user(api_client)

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
        headers=bearer_headers(access_token),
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
    access_token = login_user(api_client)

    user = db_session.scalar(
        select(User).where(User.username == "test_user")
    )

    assert user is not None

    user.is_active = False
    db_session.commit()

    response = api_client.get(
        "/v1/auth/me",
        headers=bearer_headers(access_token),
    )

    assert response.status_code == 401


def test_logout_revokes_current_session(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    access_token = login_user(
        api_client,
        device_name="Logout Device",
    )

    response = api_client.post(
        "/v1/auth/logout",
        headers=bearer_headers(access_token),
    )

    assert response.status_code == 204

    session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(access_token)
        )
    )

    assert session is not None
    assert session.revoked_at is not None

    events = get_security_events(db_session)
    logout_events = [
        event
        for event in events
        if event.event_type == "logout"
    ]

    assert len(logout_events) == 1
    assert logout_events[0].device_name == "Logout Device"
    assert logout_events[0].user_id == session.user_id


def test_logout_rolls_back_if_security_event_recording_fails(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    access_token = login_user(
        api_client,
        device_name="Logout Device",
    )

    user_session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(access_token)
        )
    )

    assert user_session is not None
    assert user_session.revoked_at is None

    def fail_recording_event(*args, **kwargs):
        raise RuntimeError("Simulated security event storage failure.")

    monkeypatch.setattr(
        "zwaxo.identity.session_management.record_security_event",
        fail_recording_event,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated security event storage failure",
    ):
        api_client.post(
            "/v1/auth/logout",
            headers=bearer_headers(access_token),
        )

    db_session.expire_all()

    user_session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(access_token)
        )
    )

    assert user_session is not None
    assert user_session.revoked_at is None

    logout_events = [
        event
        for event in get_security_events(db_session)
        if event.event_type == "logout"
    ]

    assert logout_events == []

    authenticated_response = api_client.get(
        "/v1/auth/me",
        headers=bearer_headers(access_token),
    )

    assert authenticated_response.status_code == 200


def test_logout_token_cannot_be_reused(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    access_token = login_user(api_client)
    headers = bearer_headers(access_token)

    logout_response = api_client.post(
        "/v1/auth/logout",
        headers=headers,
    )

    assert logout_response.status_code == 204

    response = api_client.get(
        "/v1/auth/me",
        headers=headers,
    )

    assert response.status_code == 401


def test_logout_rejects_missing_token(
    api_client: TestClient,
) -> None:
    response = api_client.post("/v1/auth/logout")

    assert response.status_code == 401


def test_logout_rejects_invalid_token(
    api_client: TestClient,
) -> None:
    response = api_client.post(
        "/v1/auth/logout",
        headers=bearer_headers("invalid-token"),
    )

    assert response.status_code == 401


def test_session_list_contains_current_and_other_active_sessions(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    login_user(api_client, device_name="Desktop")
    second_token = login_user(api_client, device_name="Mobile")

    response = api_client.get(
        "/v1/auth/sessions",
        headers=bearer_headers(second_token),
    )

    assert response.status_code == 200

    sessions = response.json()["sessions"]

    assert len(sessions) == 2
    assert {item["device_name"] for item in sessions} == {
        "Desktop",
        "Mobile",
    }

    current_sessions = [
        item for item in sessions if item["is_current"]
    ]

    assert len(current_sessions) == 1
    assert current_sessions[0]["device_name"] == "Mobile"

    assert all("token_hash" not in item for item in sessions)
    assert all("ip_address" not in item for item in sessions)
    assert all("access_token" not in item for item in sessions)


def test_session_list_excludes_expired_and_revoked_sessions(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    expired_token = login_user(api_client, device_name="Expired")
    revoked_token = login_user(api_client, device_name="Revoked")
    active_token = login_user(api_client, device_name="Active")

    expired_session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(expired_token)
        )
    )
    revoked_session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(revoked_token)
        )
    )

    assert expired_session is not None
    assert revoked_session is not None

    expired_session.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    revoked_session.revoked_at = datetime.now(UTC)
    db_session.commit()

    response = api_client.get(
        "/v1/auth/sessions",
        headers=bearer_headers(active_token),
    )

    assert response.status_code == 200

    sessions = response.json()["sessions"]

    assert len(sessions) == 1
    assert sessions[0]["device_name"] == "Active"


def test_session_list_rejects_missing_token(
    api_client: TestClient,
) -> None:
    response = api_client.get("/v1/auth/sessions")

    assert response.status_code == 401


def test_revoke_own_session_succeeds(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    current_token = login_user(api_client, device_name="Current")
    target_token = login_user(api_client, device_name="Other Device")

    target_session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(target_token)
        )
    )

    assert target_session is not None

    response = api_client.delete(
        f"/v1/auth/sessions/{target_session.id}",
        headers=bearer_headers(current_token),
    )

    assert response.status_code == 204

    db_session.refresh(target_session)
    assert target_session.revoked_at is not None

    events = get_security_events(db_session)
    revocation_events = [
        event
        for event in events
        if event.event_type == "session_revoked"
    ]

    assert len(revocation_events) == 1

    revocation_event = revocation_events[0]
    assert revocation_event.user_id == target_session.user_id
    assert revocation_event.device_name == "Other Device"

    current_response = api_client.get(
        "/v1/auth/me",
        headers=bearer_headers(current_token),
    )

    assert current_response.status_code == 200


def test_revoke_session_rolls_back_if_security_event_recording_fails(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    current_token = login_user(
        api_client,
        device_name="Current Device",
    )
    target_token = login_user(
        api_client,
        device_name="Target Device",
    )

    target_session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(target_token)
        )
    )

    assert target_session is not None
    assert target_session.revoked_at is None

    def fail_recording_event(*args, **kwargs):
        raise RuntimeError("Simulated security event storage failure.")

    monkeypatch.setattr(
        "zwaxo.identity.session_management.record_security_event",
        fail_recording_event,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated security event storage failure",
    ):
        api_client.delete(
            f"/v1/auth/sessions/{target_session.id}",
            headers=bearer_headers(current_token),
        )

    db_session.expire_all()

    target_session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(target_token)
        )
    )

    assert target_session is not None
    assert target_session.revoked_at is None

    revocation_events = [
        event
        for event in get_security_events(db_session)
        if event.event_type == "session_revoked"
    ]

    assert revocation_events == []

    target_response = api_client.get(
        "/v1/auth/me",
        headers=bearer_headers(target_token),
    )

    assert target_response.status_code == 200


def test_revoked_session_token_cannot_be_used(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    current_token = login_user(api_client)
    target_token = login_user(api_client, device_name="Target")

    target_session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(target_token)
        )
    )

    assert target_session is not None

    response = api_client.delete(
        f"/v1/auth/sessions/{target_session.id}",
        headers=bearer_headers(current_token),
    )

    assert response.status_code == 204

    target_response = api_client.get(
        "/v1/auth/me",
        headers=bearer_headers(target_token),
    )

    assert target_response.status_code == 401


def test_cannot_revoke_another_users_session(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    owner_token = login_user(api_client)

    owner_session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(owner_token)
        )
    )

    assert owner_session is not None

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
    )

    response = api_client.delete(
        f"/v1/auth/sessions/{owner_session.id}",
        headers=bearer_headers(second_user_token),
    )

    assert response.status_code == 404

    db_session.refresh(owner_session)
    assert owner_session.revoked_at is None

    owner_events = get_security_events(db_session)

    assert len(owner_events) == 1
    assert owner_events[0].event_type == "login_succeeded"

    second_user_events = get_security_events(
        db_session,
        username="another_user",
    )

    assert len(second_user_events) == 1
    assert second_user_events[0].event_type == "login_succeeded"


def test_revoke_unknown_session_returns_not_found(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    access_token = login_user(api_client)

    response = api_client.delete(
        f"/v1/auth/sessions/{uuid4()}",
        headers=bearer_headers(access_token),
    )

    assert response.status_code == 404


def test_revoke_malformed_session_id_returns_validation_error(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    access_token = login_user(api_client)

    response = api_client.delete(
        "/v1/auth/sessions/not-a-uuid",
        headers=bearer_headers(access_token),
    )

    assert response.status_code == 422


def test_revoke_session_rejects_missing_token(
    api_client: TestClient,
) -> None:
    response = api_client.delete(
        f"/v1/auth/sessions/{uuid4()}",
    )

    assert response.status_code == 401
