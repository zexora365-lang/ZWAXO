
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session
from zwaxo.identity.security_events import (
    LOGOUT,
    SESSION_REVOKED,
    record_security_event,
)
from zwaxo.identity.session import UserSession


class SessionNotFoundError(Exception):
    """Raised when an active session cannot be found for the user."""


def list_active_sessions(
    db: Session,
    user_id: UUID,
) -> list[UserSession]:
    """Return the user's active, unexpired sessions."""

    now = datetime.now(UTC)

    statement = (
        select(UserSession)
        .where(
            UserSession.user_id == user_id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        )
        .order_by(UserSession.created_at.desc(), UserSession.id)
    )

    return list(db.scalars(statement).all())


def revoke_session(
    db: Session,
    user_id: UUID,
    session_id: UUID,
) -> UserSession:
    """Revoke one active session belonging to the specified user."""

    try:
        now = datetime.now(UTC)

        statement = select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user_id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        )

        user_session = db.scalar(statement)

        if user_session is None:
            raise SessionNotFoundError

        user_session.revoked_at = now

        record_security_event(
            db,
            user_id=user_id,
            event_type=SESSION_REVOKED,
            ip_address=user_session.ip_address,
            device_name=user_session.device_name,
            occurred_at=now,
        )

        db.commit()
        db.refresh(user_session)

        return user_session

    except Exception:
        db.rollback()
        raise


def revoke_current_session(
    db: Session,
    current_session: UserSession,
) -> None:
    """Revoke the exact session used to authenticate the request."""

    try:
        now = datetime.now(UTC)

        current_session.revoked_at = now

        record_security_event(
            db,
            user_id=current_session.user_id,
            event_type=LOGOUT,
            ip_address=current_session.ip_address,
            device_name=current_session.device_name,
            occurred_at=now,
        )

        db.commit()

    except Exception:
        db.rollback()
        raise
