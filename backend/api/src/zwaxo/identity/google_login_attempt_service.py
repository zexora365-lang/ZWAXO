
import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session
from zwaxo.core.config import get_settings
from zwaxo.identity.google_login_attempt import GoogleLoginAttempt


class GoogleLoginAttemptError(Exception):
    """Raised when a Google login attempt is invalid or cannot be used."""


@dataclass(frozen=True)
class CreatedGoogleLoginAttempt:
    """One-time values returned when a login attempt is created."""

    attempt_id: UUID
    state: str
    nonce: str
    expires_at: datetime


@dataclass(frozen=True)
class ConsumedGoogleLoginAttempt:
    """Trusted, persisted data returned after successful consumption."""

    attempt_id: UUID
    nonce_hash: str
    client_id: str
    redirect_uri: str
    consumed_at: datetime


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _is_valid_pkce_challenge(value: str) -> bool:
    return (
        isinstance(value, str)
        and re.fullmatch(r"[A-Za-z0-9_-]{43}", value) is not None
    )


def _is_valid_pkce_verifier(value: str) -> bool:
    return (
        isinstance(value, str)
        and re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", value)
        is not None
    )


def _pkce_challenge_from_verifier(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()

    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _normalize_datetime(value: datetime) -> datetime:
    """Normalize database timestamps to UTC for safe comparison."""

    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)

    return value.astimezone(UTC)


def create_google_login_attempt(
    db: Session,
    *,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
) -> CreatedGoogleLoginAttempt:
    """Create a short-lived Google login attempt."""

    settings = get_settings()

    if (
        not isinstance(client_id, str)
        or client_id not in settings.google_oauth_client_id_allowlist
    ):
        raise GoogleLoginAttemptError("Google login configuration is invalid.")

    if (
        not isinstance(redirect_uri, str)
        or redirect_uri
        not in settings.google_oauth_redirect_uri_allowlist
    ):
        raise GoogleLoginAttemptError("Google login configuration is invalid.")

    if len(redirect_uri) > 2048:
        raise GoogleLoginAttemptError("Google login configuration is invalid.")

    if not _is_valid_pkce_challenge(code_challenge):
        raise GoogleLoginAttemptError("Google login request is invalid.")

    now = datetime.now(UTC)
    expires_at = now + timedelta(
        seconds=settings.google_login_attempt_expire_seconds
    )

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)

    attempt = GoogleLoginAttempt(
        state_hash=_sha256_hex(state),
        nonce_hash=_sha256_hex(nonce),
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method="S256",
        expires_at=expires_at,
    )

    try:
        db.add(attempt)
        db.commit()
        db.refresh(attempt)
    except Exception:
        db.rollback()
        raise

    return CreatedGoogleLoginAttempt(
        attempt_id=attempt.id,
        state=state,
        nonce=nonce,
        expires_at=expires_at,
    )


def consume_google_login_attempt(
    db: Session,
    *,
    state: str,
    client_id: str,
    redirect_uri: str,
    code_verifier: str,
) -> ConsumedGoogleLoginAttempt:
    """Validate and atomically consume a single-use login attempt."""

    if not isinstance(state, str) or not state:
        raise GoogleLoginAttemptError("Google login attempt is invalid.")

    if not isinstance(client_id, str) or not client_id:
        raise GoogleLoginAttemptError("Google login attempt is invalid.")

    if not isinstance(redirect_uri, str) or not redirect_uri:
        raise GoogleLoginAttemptError("Google login attempt is invalid.")

    if not _is_valid_pkce_verifier(code_verifier):
        raise GoogleLoginAttemptError("Google login attempt is invalid.")

    state_hash = _sha256_hex(state)

    attempt = db.scalar(
        select(GoogleLoginAttempt).where(
            GoogleLoginAttempt.state_hash == state_hash
        )
    )

    if attempt is None:
        raise GoogleLoginAttemptError("Google login attempt is invalid.")

    now = datetime.now(UTC)

    if _normalize_datetime(attempt.expires_at) <= now:
        raise GoogleLoginAttemptError("Google login attempt is invalid.")

    if attempt.consumed_at is not None:
        raise GoogleLoginAttemptError("Google login attempt is invalid.")

    if (
        attempt.client_id != client_id
        or attempt.redirect_uri != redirect_uri
        or attempt.code_challenge_method != "S256"
    ):
        raise GoogleLoginAttemptError("Google login attempt is invalid.")

    calculated_challenge = _pkce_challenge_from_verifier(code_verifier)

    if not hmac.compare_digest(
        calculated_challenge,
        attempt.code_challenge,
    ):
        raise GoogleLoginAttemptError("Google login attempt is invalid.")

    nonce_hash = attempt.nonce_hash
    attempt_id = attempt.id

    try:
        result = db.execute(
            update(GoogleLoginAttempt)
            .where(
                GoogleLoginAttempt.id == attempt_id,
                GoogleLoginAttempt.state_hash == state_hash,
                GoogleLoginAttempt.consumed_at.is_(None),
                GoogleLoginAttempt.expires_at > now,
            )
            .values(consumed_at=now)
            .execution_options(synchronize_session=False)
        )

        if result.rowcount != 1:
            db.rollback()
            raise GoogleLoginAttemptError(
                "Google login attempt is invalid."
            )

        db.commit()

    except GoogleLoginAttemptError:
        raise

    except Exception:
        db.rollback()
        raise

    return ConsumedGoogleLoginAttempt(
        attempt_id=attempt_id,
        nonce_hash=nonce_hash,
        client_id=client_id,
        redirect_uri=redirect_uri,
        consumed_at=now,
    )


def hash_google_nonce_claim(nonce: str) -> str:
    """Hash a nonce claim for comparison with its stored hash."""

    if not isinstance(nonce, str) or not nonce:
        raise GoogleLoginAttemptError("Google identity is invalid.")

    return _sha256_hex(nonce)
