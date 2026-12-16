
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session
from zwaxo.core.config import get_settings
from zwaxo.identity.credentials import UserCredential
from zwaxo.identity.passwords import verify_password_and_update
from zwaxo.identity.session import UserSession
from zwaxo.identity.tokens import generate_access_token, hash_access_token
from zwaxo.identity.user import User


class AuthenticationError(Exception):
    """Raised when login credentials are invalid or the account is inactive."""


def authenticate_user(
    db: Session,
    identifier: str,
    password: str,
    device_name: str | None = None,
    ip_address: str | None = None,
) -> tuple[User, str, int]:
    """Authenticate a user and create a persistent access-token session."""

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

        if user is None or not user.is_active:
            raise AuthenticationError(
                "Invalid username/email or password."
            )

        credential = db.scalar(
            select(UserCredential)
            .where(UserCredential.user_id == user.id)
            .with_for_update()
        )

        if credential is None:
            raise AuthenticationError(
                "Invalid username/email or password."
            )

        verified, upgraded_hash = verify_password_and_update(
            password,
            credential.password_hash,
        )

        if not verified:
            raise AuthenticationError(
                "Invalid username/email or password."
            )

        settings = get_settings()
        now = datetime.now(UTC)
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
        db.commit()

        return (
            user,
            access_token,
            settings.access_token_expire_minutes * 60,
        )

    except Exception:
        db.rollback()
        raise
