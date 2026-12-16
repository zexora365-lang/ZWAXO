
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.core.main import app
from zwaxo.database.dependencies import get_db
from zwaxo.database.models import Base, UserSecurityEvent, UserSession


@pytest.fixture
def test_session_factory():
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

    yield factory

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
def db_session(test_session_factory) -> Generator[Session, None, None]:
    with test_session_factory() as session:
        yield session


@pytest.fixture
def registered_user(api_client: TestClient) -> None:
    response = api_client.post(
        "/v1/auth/register",
        json={
            "username": "transaction_user",
            "email": "transaction@example.com",
            "password": "Strong-Password-123!",
            "display_name": "Transaction User",
        },
    )

    assert response.status_code == 201


def test_successful_login_rolls_back_session_if_event_recording_fails(
    api_client: TestClient,
    registered_user: None,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_recording_event(*args, **kwargs):
        raise RuntimeError("Simulated security event storage failure.")

    monkeypatch.setattr(
        "zwaxo.identity.authentication.record_security_event",
        fail_recording_event,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated security event storage failure",
    ):
        api_client.post(
            "/v1/auth/login",
            json={
                "identifier": "transaction_user",
                "password": "Strong-Password-123!",
                "device_name": "Transaction Test Device",
            },
        )

    db_session.expire_all()

    sessions = db_session.scalars(
        select(UserSession)
    ).all()

    events = db_session.scalars(
        select(UserSecurityEvent)
    ).all()

    assert sessions == []
    assert events == []
