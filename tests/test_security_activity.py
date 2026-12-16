
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.database.models import Base, User
from zwaxo.identity.registration import register_user
from zwaxo.identity.schemas import RegistrationRequest
from zwaxo.identity.security_activity import list_security_activity
from zwaxo.identity.security_events import (
    LOGIN_FAILED,
    LOGIN_SUCCEEDED,
    record_security_event,
)


@pytest.fixture
def db_session():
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

    with test_session_factory() as session:
        yield session

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def test_user(db_session: Session) -> User:
    return register_user(
        db_session,
        RegistrationRequest(
            username="activity_user",
            email="activity@example.com",
            password="Strong-Password-123!",
            display_name="Activity User",
        ),
    )


@pytest.fixture
def second_user(db_session: Session) -> User:
    return register_user(
        db_session,
        RegistrationRequest(
            username="second_user",
            email="second@example.com",
            password="Strong-Password-123!",
            display_name="Second User",
        ),
    )


def test_security_activity_returns_newest_events_first(
    db_session: Session,
    test_user: User,
) -> None:
    now = datetime.now(UTC)

    record_security_event(
        db_session,
        user_id=test_user.id,
        event_type=LOGIN_SUCCEEDED,
        occurred_at=now - timedelta(minutes=10),
    )
    record_security_event(
        db_session,
        user_id=test_user.id,
        event_type=LOGIN_FAILED,
        occurred_at=now - timedelta(minutes=5),
    )
    record_security_event(
        db_session,
        user_id=test_user.id,
        event_type=LOGIN_SUCCEEDED,
        occurred_at=now,
    )

    db_session.commit()

    events, has_more = list_security_activity(
        db_session,
        test_user.id,
    )

    assert len(events) == 3
    assert events[0].event_type == LOGIN_SUCCEEDED
    assert events[1].event_type == LOGIN_FAILED
    assert events[2].event_type == LOGIN_SUCCEEDED
    assert has_more is False


def test_security_activity_paginates_results(
    db_session: Session,
    test_user: User,
) -> None:
    now = datetime.now(UTC)

    for minutes_ago in range(5):
        record_security_event(
            db_session,
            user_id=test_user.id,
            event_type=LOGIN_SUCCEEDED,
            occurred_at=now - timedelta(minutes=minutes_ago),
        )

    db_session.commit()

    first_page, first_has_more = list_security_activity(
        db_session,
        test_user.id,
        limit=2,
        offset=0,
    )

    second_page, second_has_more = list_security_activity(
        db_session,
        test_user.id,
        limit=2,
        offset=2,
    )

    final_page, final_has_more = list_security_activity(
        db_session,
        test_user.id,
        limit=2,
        offset=4,
    )

    assert len(first_page) == 2
    assert first_has_more is True

    assert len(second_page) == 2
    assert second_has_more is True

    assert len(final_page) == 1
    assert final_has_more is False

    first_ids = {event.id for event in first_page}
    second_ids = {event.id for event in second_page}
    final_ids = {event.id for event in final_page}

    assert first_ids.isdisjoint(second_ids)
    assert first_ids.isdisjoint(final_ids)
    assert second_ids.isdisjoint(final_ids)


def test_security_activity_is_isolated_by_user(
    db_session: Session,
    test_user: User,
    second_user: User,
) -> None:
    record_security_event(
        db_session,
        user_id=test_user.id,
        event_type=LOGIN_SUCCEEDED,
    )
    record_security_event(
        db_session,
        user_id=second_user.id,
        event_type=LOGIN_FAILED,
    )

    db_session.commit()

    first_user_events, _ = list_security_activity(
        db_session,
        test_user.id,
    )

    second_user_events, _ = list_security_activity(
        db_session,
        second_user.id,
    )

    assert len(first_user_events) == 1
    assert first_user_events[0].user_id == test_user.id
    assert first_user_events[0].event_type == LOGIN_SUCCEEDED

    assert len(second_user_events) == 1
    assert second_user_events[0].user_id == second_user.id
    assert second_user_events[0].event_type == LOGIN_FAILED


def test_security_activity_returns_empty_result_for_user_without_events(
    db_session: Session,
    test_user: User,
) -> None:
    events, has_more = list_security_activity(
        db_session,
        test_user.id,
    )

    assert events == []
    assert has_more is False


@pytest.mark.parametrize("limit", [0, -1, 101])
def test_security_activity_rejects_invalid_limit(
    db_session: Session,
    test_user: User,
    limit: int,
) -> None:
    with pytest.raises(ValueError, match="Limit"):
        list_security_activity(
            db_session,
            test_user.id,
            limit=limit,
        )


@pytest.mark.parametrize("offset", [-1, 10001])
def test_security_activity_rejects_invalid_offset(
    db_session: Session,
    test_user: User,
    offset: int,
) -> None:
    with pytest.raises(ValueError, match="Offset"):
        list_security_activity(
            db_session,
            test_user.id,
            offset=offset,
        )
