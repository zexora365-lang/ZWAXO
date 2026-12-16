
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session
from zwaxo.core.config import get_settings
from zwaxo.identity.credentials import UserCredential
from zwaxo.identity.passwords import verify_password_and_update
from zwaxo.identity.security_events import (
    LOGIN_FAILED,
    LOGIN_SUCCEEDED,
    record_security_event,
)
from zwaxo.identity.session import UserSession
from zwaxo.identity.tokens import generate_access_token, hash_access_token
from zwaxo.identity.user import User


class AuthenticationError(Exception):
    """Raised when login credentials are invalid or the account is inactive."""


def _record_failed_login(
    db: Session,
    *,
    user: User,
    device_name: str | None,
    ip_address: str | None,
    occurred_at: datetime,
) -> None:
    """Persist a failed-login event without creating an access session."""

    record_security_event(
        db,
        user_id=user.id,
        event_type=LOGIN_FAILED,
        ip_address=ip_address,
        device_name=device_name,
        occurred_at=occurred_at,
    )

    db.commit()


def authenticate_user(
    db: Session,
    identifier: str,
    password: str,
    device_name: str | None = None,
    ip_address: str | None = None,
) -> tuple[User, str, int]:
    """Authenticate a user and record the corresponding security event."""

    normalized_identifier = identifier.strip().lower()

    try:
        user = db.scalar(
            select(User).where(
                or_(
                    func.lower(User.username) == normalized_identifier,
                    func.lower(User.email) == normalized_identifier,
                )
            )
        )

        # Unknown identifiers receive the same public error, but cannot
        # produce a user-specific security event.
        if user is None:
            raise AuthenticationError(
                "Invalid username/email or password."
            )

        now = datetime.now(UTC)

        if not user.is_active:
            _record_failed_login(
                db,
                user=user,
                device_name=device_name,
                ip_address=ip_address,
                occurred_at=now,
            )

            raise AuthenticationError(
                "Invalid username/email or password."
            )

        credential = db.scalar(
            select(UserCredential)
            .where(UserCredential.user_id == user.id)
            .with_for_update()
        )

        if credential is None:
            _record_failed_login(
                db,
                user=user,
                device_name=device_name,
                ip_address=ip_address,
                occurred_at=now,
            )

            raise AuthenticationError(
                "Invalid username/email or password."
            )

        verified, upgraded_hash = verify_password_and_update(
            password,
            credential.password_hash,
        )

        if not verified:
            _record_failed_login(
                db,
                user=user,
                device_name=device_name,
                ip_address=ip_address,
                occurred_at=now,
            )

            raise AuthenticationError(
                "Invalid username/email or password."
            )

        settings = get_settings()
        expires_at = now + timedelta(
            minutes=settings.access_token_expire_minutes
        )
        access_token = generate_access_token()

        if upgraded_hash is not None:
            credential.password_hash = upgraded_hash
            credential.password_changed_at = now

        session = UserSession(
            user_id=user.id,
            token_hash=hash_access_token(access_token),
            device_name=device_name,
            ip_address=ip_address,
            expires_at=expires_at,
        )

        db.add(session)

        record_security_event(
            db,
            user_id=user.id,
            event_type=LOGIN_SUCCEEDED,
            ip_address=ip_address,
            device_name=device_name,
            occurred_at=now,
        )

        db.commit()

        return (
            user,
            access_token,
            settings.access_token_expire_minutes * 60,
        )

    except AuthenticationError:
        # Failed-login events have already been committed when applicable.
        # Do not roll back those records.
        raise

    except Exception:
        db.rollback()
        raise
