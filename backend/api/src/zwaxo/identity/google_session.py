from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session
from zwaxo.core.config import get_settings
from zwaxo.identity.account_provisioning import ExternalIdentityData
from zwaxo.identity.external_identity import UserExternalIdentity
from zwaxo.identity.security_events import (
    LOGIN_SUCCEEDED,
    record_security_event,
)
from zwaxo.identity.session import UserSession
from zwaxo.identity.tokens import (
    generate_access_token,
    hash_access_token,
)
from zwaxo.identity.user import User


class GoogleSessionError(Exception):
    """Raised when a Google identity cannot access a ZWAXO account."""


def create_google_session(
    db: Session,
    *,
    identity: ExternalIdentityData,
    device_name: str | None = None,
    ip_address: str | None = None,
) -> tuple[User, str, int]:
    """Create a ZWAXO session for an already-linked Google identity."""

    if (
        identity.provider != "google"
        or identity.issuer != "https://accounts.google.com"
        or not identity.subject
    ):
        raise GoogleSessionError("Google authentication failed.")

    try:
        user = db.scalar(
            select(User)
            .join(
                UserExternalIdentity,
                UserExternalIdentity.user_id == User.id,
            )
            .where(
                UserExternalIdentity.provider == identity.provider,
                UserExternalIdentity.issuer == identity.issuer,
                UserExternalIdentity.subject == identity.subject,
            )
            .with_for_update(of=User)
        )

        if user is None or not user.is_active:
            raise GoogleSessionError("Google authentication failed.")

        now = datetime.now(UTC)
        settings = get_settings()

        expires_at = now + timedelta(minutes=settings.access_token_expire_minutes)

        access_token = generate_access_token()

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

    except Exception:
        db.rollback()
        raise
