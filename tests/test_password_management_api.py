
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.main import app
from zwaxo.database.dependencies import get_db
from zwaxo.database.models import Base, UserSecurityEvent
from zwaxo.identity.credentials import UserCredential
from zwaxo.identity.security_events import PASSWORD_CHANGED
from zwaxo.identity.session import UserSession
from zwaxo.identity.tokens import hash_access_token
from zwaxo.identity.user import User

CURRENT_PASSWORD = "Strong-Password-123!"
NEW_PASSWORD = "New-Strong-456!"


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
            "password": CURRENT_PASSWORD,
            "display_name": "Test User",
        },
    )

    assert response.status_code == 201
    return response.json()


def bearer_headers(access_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {access_token}"}


def login_user(
    api_client: TestClient,
    identifier: str = "test_user",
    password: str = CURRENT_PASSWORD,
    device_name: str = "Test Device",
) -> str:
    response = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": identifier,
            "password": password,
            "device_name": device_name,
        },
    )

    assert response.status_code == 200
    return response.json()["access_token"]


def change_password_request(
    api_client: TestClient,
    access_token: str,
    current_password: str = CURRENT_PASSWORD,
    new_password: str = NEW_PASSWORD,
):
    return api_client.post(
        "/v1/auth/password/change",
        headers=bearer_headers(access_token),
        json={
            "current_password": current_password,
            "new_password": new_password,
        },
    )


def get_user_credential(
    db_session: Session,
) -> UserCredential:
    credential = db_session.scalar(
        select(UserCredential).join(User).where(
            User.username == "test_user"
        )
    )

    assert credential is not None
    return credential


def get_session(
    db_session: Session,
    access_token: str,
) -> UserSession:
    user_session = db_session.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_access_token(access_token)
        )
    )

    assert user_session is not None
    return user_session


def get_security_events(
    db_session: Session,
) -> list[UserSecurityEvent]:
    return list(
        db_session.scalars(
            select(UserSecurityEvent)
            .join(User)
            .where(User.username == "test_user")
            .order_by(
                UserSecurityEvent.created_at,
                UserSecurityEvent.id,
            )
        ).all()
    )


def test_password_change_succeeds_and_preserves_current_session(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    current_token = login_user(
        api_client,
        device_name="Current Device",
    )
    other_token = login_user(
        api_client,
        device_name="Other Device",
    )

    current_session = get_session(db_session, current_token)
    other_session = get_session(db_session, other_token)

    response = change_password_request(
        api_client,
        current_token,
    )

    assert response.status_code == 204

    db_session.refresh(current_session)
    db_session.refresh(other_session)

    assert current_session.revoked_at is None
    assert other_session.revoked_at is not None

    credential = get_user_credential(db_session)

    assert credential.password_changed_at is not None
    assert credential.password_hash != CURRENT_PASSWORD

    events = get_security_events(db_session)
    password_events = [
        event
        for event in events
        if event.event_type == PASSWORD_CHANGED
    ]

    assert len(password_events) == 1

    password_event = password_events[0]
    assert password_event.device_name == "Current Device"
    assert password_event.created_at is not None

    current_response = api_client.get(
        "/v1/auth/me",
        headers=bearer_headers(current_token),
    )

    assert current_response.status_code == 200

    other_response = api_client.get(
        "/v1/auth/me",
        headers=bearer_headers(other_token),
    )

    assert other_response.status_code == 401


def test_password_change_rolls_back_if_security_event_recording_fails(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    current_token = login_user(
        api_client,
        device_name="Current Device",
    )
    other_token = login_user(
        api_client,
        device_name="Other Device",
    )

    credential = get_user_credential(db_session)
    current_session = get_session(db_session, current_token)
    other_session = get_session(db_session, other_token)

    original_password_hash = credential.password_hash
    original_password_changed_at = credential.password_changed_at

    def fail_recording_event(*args, **kwargs):
        raise RuntimeError("Simulated security event storage failure.")

    monkeypatch.setattr(
        "zwaxo.identity.password_management.record_security_event",
        fail_recording_event,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated security event storage failure",
    ):
        change_password_request(
            api_client,
            current_token,
        )

    db_session.expire_all()

    credential = get_user_credential(db_session)
    current_session = get_session(db_session, current_token)
    other_session = get_session(db_session, other_token)

    assert credential.password_hash == original_password_hash
    assert credential.password_changed_at == original_password_changed_at

    assert current_session.revoked_at is None
    assert other_session.revoked_at is None

    password_events = [
        event
        for event in get_security_events(db_session)
        if event.event_type == PASSWORD_CHANGED
    ]

    assert password_events == []

    old_password_login = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": "test_user",
            "password": CURRENT_PASSWORD,
        },
    )

    assert old_password_login.status_code == 200


def test_password_change_rejects_incorrect_current_password(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    current_token = login_user(api_client)
    other_token = login_user(
        api_client,
        device_name="Other Device",
    )

    credential = get_user_credential(db_session)
    original_hash = credential.password_hash

    response = change_password_request(
        api_client,
        current_token,
        current_password="Wrong-Password-123!",
    )

    assert response.status_code == 400

    db_session.refresh(credential)

    assert credential.password_hash == original_hash
    assert credential.password_changed_at is None

    other_session = get_session(db_session, other_token)
    assert other_session.revoked_at is None

    assert not [
        event
        for event in get_security_events(db_session)
        if event.event_type == PASSWORD_CHANGED
    ]


def test_password_change_rejects_reusing_current_password(
    api_client: TestClient,
    registered_user: dict,
    db_session: Session,
) -> None:
    current_token = login_user(api_client)

    credential = get_user_credential(db_session)
    original_hash = credential.password_hash

    response = change_password_request(
        api_client,
        current_token,
        new_password=CURRENT_PASSWORD,
    )

    assert response.status_code == 400

    db_session.refresh(credential)

    assert credential.password_hash == original_hash
    assert credential.password_changed_at is None

    assert not [
        event
        for event in get_security_events(db_session)
        if event.event_type == PASSWORD_CHANGED
    ]


@pytest.mark.parametrize(
    "new_password",
    [
        "short",
        "alllowercase123!",
        "ALLUPPERCASE123!",
        "NoNumbersHere!!",
        "NoSpecialCharacters123",
        "ThisPasswordIsDefinitelyTooLong123!",
    ],
)
def test_password_change_rejects_weak_passwords(
    api_client: TestClient,
    registered_user: dict,
    new_password: str,
) -> None:
    current_token = login_user(api_client)

    response = change_password_request(
        api_client,
        current_token,
        new_password=new_password,
    )

    assert response.status_code == 422


def test_password_change_rejects_missing_authentication(
    api_client: TestClient,
) -> None:
    response = api_client.post(
        "/v1/auth/password/change",
        json={
            "current_password": CURRENT_PASSWORD,
            "new_password": NEW_PASSWORD,
        },
    )

    assert response.status_code == 401


def test_new_password_works_and_old_password_is_rejected(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    current_token = login_user(api_client)

    response = change_password_request(
        api_client,
        current_token,
    )

    assert response.status_code == 204

    old_password_response = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": "test_user",
            "password": CURRENT_PASSWORD,
        },
    )

    assert old_password_response.status_code == 401

    new_password_response = api_client.post(
        "/v1/auth/login",
        json={
            "identifier": "test_user",
            "password": NEW_PASSWORD,
        },
    )

    assert new_password_response.status_code == 200


def test_password_change_does_not_revoke_another_users_sessions(
    api_client: TestClient,
    registered_user: dict,
) -> None:
    first_user_token = login_user(api_client)

    second_user_registration = api_client.post(
        "/v1/auth/register",
        json={
            "username": "another_user",
            "email": "another@example.com",
            "password": CURRENT_PASSWORD,
            "display_name": "Another User",
        },
    )

    assert second_user_registration.status_code == 201

    second_user_token = login_user(
        api_client,
        identifier="another_user",
        device_name="Another User Device",
    )

    response = change_password_request(
        api_client,
        first_user_token,
    )

    assert response.status_code == 204

    second_user_response = api_client.get(
        "/v1/auth/me",
        headers=bearer_headers(second_user_token),
    )

    assert second_user_response.status_code == 200
    assert second_user_response.json()["username"] == "another_user"
