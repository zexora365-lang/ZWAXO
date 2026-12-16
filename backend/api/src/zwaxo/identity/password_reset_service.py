
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from zwaxo.core.config import get_settings
from zwaxo.identity.credentials import UserCredential
from zwaxo.identity.password_reset import PasswordResetToken
from zwaxo.identity.password_reset_email import (
    PasswordResetEmail,
    PasswordResetEmailDeliveryError,
    PasswordResetEmailSender,
)
from zwaxo.identity.passwords import hash_password, verify_password
from zwaxo.identity.security_events import (
    PASSWORD_RESET,
    record_security_event,
)
from zwaxo.identity.session import UserSession
from zwaxo.identity.tokens import (
    generate_password_reset_token,
    hash_password_reset_token,
)
from zwaxo.identity.user import User


class PasswordResetError(Exception):
    """Base exception for password-reset operations."""


class InvalidPasswordResetTokenError(PasswordResetError):
    """Raised when a reset token is invalid, expired, or consumed."""


class PasswordResetReuseError(PasswordResetError):
    """Raised when the new password matches the existing password."""


def request_password_reset(
    db: Session,
    *,
    email: str,
    email_sender: PasswordResetEmailSender,
) -> None:
    """Create a hashed, expiring reset token and send it by email."""

    normalized_email = email.strip().lower()

    user = db.scalar(
        select(User)
        .join(
            UserCredential,
            UserCredential.user_id == User.id,
        )
        .where(
            func.lower(User.email) == normalized_email,
            User.is_active.is_(True),
        )
        .with_for_update()
    )

    if user is None:
        return

    settings = get_settings()
    now = datetime.now(UTC)
    raw_token = generate_password_reset_token()

    reset_record = PasswordResetToken(
        user_id=user.id,
        token_hash=hash_password_reset_token(raw_token),
        expires_at=now
        + timedelta(
            minutes=settings.password_reset_token_expire_minutes
        ),
    )

    try:
        db.execute(
            update(PasswordResetToken)
            .where(
                PasswordResetToken.user_id == user.id,
                PasswordResetToken.consumed_at.is_(None),
            )
            .values(consumed_at=now)
            .execution_options(synchronize_session=False)
        )

        db.add(reset_record)
        db.commit()

    except Exception:
        db.rollback()
        raise

    message = PasswordResetEmail(
        recipient=user.email,
        reset_token=raw_token,
        expires_in_minutes=settings.password_reset_token_expire_minutes,
    )

    try:
        email_sender.send_password_reset_email(message)

    except Exception as exc:
        try:
            db.rollback()

            db.execute(
                update(PasswordResetToken)
                .where(
                    PasswordResetToken.id == reset_record.id,
                    PasswordResetToken.consumed_at.is_(None),
                )
                .values(consumed_at=datetime.now(UTC))
                .execution_options(synchronize_session=False)
            )

            db.commit()

        except SQLAlchemyError:
            db.rollback()

        raise PasswordResetEmailDeliveryError(
            "Password-reset email delivery failed."
        ) from exc


def confirm_password_reset(
    db: Session,
    *,
    token: str,
    new_password: str,
    ip_address: str | None = None,
    device_name: str | None = None,
) -> int:
    """Consume a reset token and atomically reset the account password."""

    now = datetime.now(UTC)
    token_hash = hash_password_reset_token(token)

    try:
        consumed_user_id = db.execute(
            update(PasswordResetToken)
            .where(
                PasswordResetToken.token_hash == token_hash,
                PasswordResetToken.consumed_at.is_(None),
                PasswordResetToken.expires_at > now,
            )
            .values(consumed_at=now)
            .returning(PasswordResetToken.user_id)
            .execution_options(synchronize_session=False)
        ).scalar_one_or_none()

        if consumed_user_id is None:
            raise InvalidPasswordResetTokenError(
                "The password-reset token is invalid or expired."
            )

        user = db.scalar(
            select(User)
            .where(User.id == consumed_user_id)
            .with_for_update()
        )

        if user is None or not user.is_active:
            raise InvalidPasswordResetTokenError(
                "The password-reset token is invalid or expired."
            )

        credential = db.scalar(
            select(UserCredential)
            .where(UserCredential.user_id == user.id)
            .with_for_update()
        )

        if credential is None:
            raise InvalidPasswordResetTokenError(
                "The password-reset token is invalid or expired."
            )

        if verify_password(new_password, credential.password_hash):
            raise PasswordResetReuseError(
                "The new password must be different from the current password."
            )

        credential.password_hash = hash_password(new_password)
        credential.password_changed_at = now

        revoked_result = db.execute(
            update(UserSession)
            .where(
                UserSession.user_id == user.id,
                UserSession.revoked_at.is_(None),
            )
            .values(revoked_at=now)
            .execution_options(synchronize_session=False)
        )

        revoked_count = max(revoked_result.rowcount or 0, 0)

        record_security_event(
            db,
            user_id=user.id,
            event_type=PASSWORD_RESET,
            ip_address=ip_address,
            device_name=device_name,
            occurred_at=now,
        )

        db.commit()
        return revoked_count

    except Exception:
        db.rollback()
        raise
