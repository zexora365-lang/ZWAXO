
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session
from zwaxo.core.config import get_settings
from zwaxo.identity.credentials import UserCredential
from zwaxo.identity.login_rate_limiter import (
    check_login_rate_limit,
    clear_login_rate_limits,
    record_login_failure,
)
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
    identifier: str,
    user: User | None,
    device_name: str | None,
    ip_address: str | None,
    occurred_at: datetime,
) -> None:
    """Persist rate-limit counters and any applicable security event."""

    record_login_failure(
        db,
        identifier=identifier,
        ip_address=ip_address,
        now=occurred_at,
    )

    if user is not None:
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
    """Authenticate a user with account and IP rate-limit protection."""

    normalized_identifier = identifier.strip().lower()

    try:
        now = datetime.now(UTC)

        check_login_rate_limit(
            db,
            identifier=normalized_identifier,
            ip_address=ip_address,
            now=now,
        )

        user = db.scalar(
            select(User).where(
                or_(
                    func.lower(User.username) == normalized_identifier,
                    func.lower(User.email) == normalized_identifier,
                )
            )
        )

        # Unknown identifiers receive the same public error and still
        # contribute to account and IP rate-limit counters.
        if user is None:
            _record_failed_login(
                db,
                identifier=normalized_identifier,
                user=None,
                device_name=device_name,
                ip_address=ip_address,
                occurred_at=now,
            )

            raise AuthenticationError(
                "Invalid username/email or password."
            )

        if not user.is_active:
            _record_failed_login(
                db,
                identifier=normalized_identifier,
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
                identifier=normalized_identifier,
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
                identifier=normalized_identifier,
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

        # Clear this account's failures, but preserve the shared IP bucket.
        clear_login_rate_limits(
            db,
            identifier=normalized_identifier,
        )

        db.commit()

        return (
            user,
            access_token,
            settings.access_token_expire_minutes * 60,
        )

    except AuthenticationError:
        # Failed-login counters and events have already been committed.
        raise

    except Exception:
        db.rollback()
        raise
