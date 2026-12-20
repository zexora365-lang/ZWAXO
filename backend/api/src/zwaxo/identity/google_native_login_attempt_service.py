
import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session
from zwaxo.core.config import get_settings
from zwaxo.identity.google_native_login_attempt import (
    GoogleNativeLoginAttempt,
)


class GoogleNativeLoginAttemptError(Exception):
    """Raised when a native Google login attempt is invalid."""


@dataclass(frozen=True)
class CreatedGoogleNativeLoginAttempt:
    attempt_id: UUID
    state: str
    nonce: str
    expires_at: datetime


@dataclass(frozen=True)
class ConsumedGoogleNativeLoginAttempt:
    attempt_id: UUID
    nonce_hash: str
    expires_at: datetime


_STATE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43,128}$")


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _normalize_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)

    return value.astimezone(UTC)


def _is_valid_state(value: str) -> bool:
    return bool(_STATE_PATTERN.fullmatch(value))


def create_google_native_login_attempt(
    db: Session,
) -> CreatedGoogleNativeLoginAttempt:
    """Create a short-lived native Google login attempt."""

    settings = get_settings()

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)

    now = datetime.now(UTC)
    expires_at = now + timedelta(
        seconds=settings.google_login_attempt_expire_seconds
    )

    attempt = GoogleNativeLoginAttempt(
        state_hash=_sha256_hex(state),
        nonce_hash=_sha256_hex(nonce),
        expires_at=expires_at,
    )

    try:
        db.add(attempt)
        db.commit()
        db.refresh(attempt)

        return CreatedGoogleNativeLoginAttempt(
            attempt_id=attempt.id,
            state=state,
            nonce=nonce,
            expires_at=_normalize_datetime(attempt.expires_at),
        )
    except Exception:
        db.rollback()
        raise


def consume_google_native_login_attempt(
    db: Session,
    *,
    state: str,
) -> ConsumedGoogleNativeLoginAttempt:
    """Validate and atomically consume a native Google login attempt."""

    if not isinstance(state, str) or not _is_valid_state(state):
        raise GoogleNativeLoginAttemptError(
            "Google login attempt is invalid."
        )

    state_hash = _sha256_hex(state)
    now = datetime.now(UTC)

    try:
        attempt = db.scalar(
            select(GoogleNativeLoginAttempt).where(
                GoogleNativeLoginAttempt.state_hash == state_hash,
            )
        )

        if attempt is None:
            raise GoogleNativeLoginAttemptError(
                "Google login attempt is invalid."
            )

        expires_at = _normalize_datetime(attempt.expires_at)

        if (
            attempt.consumed_at is not None
            or expires_at <= now
        ):
            raise GoogleNativeLoginAttemptError(
                "Google login attempt is invalid."
            )

        result = db.execute(
            update(GoogleNativeLoginAttempt)
            .where(
                GoogleNativeLoginAttempt.id == attempt.id,
                GoogleNativeLoginAttempt.consumed_at.is_(None),
                GoogleNativeLoginAttempt.expires_at > now,
            )
            .values(consumed_at=now)
            .execution_options(synchronize_session=False)
        )

        if result.rowcount != 1:
            db.rollback()
            raise GoogleNativeLoginAttemptError(
                "Google login attempt is invalid."
            )

        consumed = ConsumedGoogleNativeLoginAttempt(
            attempt_id=attempt.id,
            nonce_hash=attempt.nonce_hash,
            expires_at=expires_at,
        )

        db.commit()

        return consumed

    except GoogleNativeLoginAttemptError:
        raise
    except Exception:
        db.rollback()
        raise
