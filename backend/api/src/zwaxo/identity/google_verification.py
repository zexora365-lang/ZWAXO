import hashlib
import hmac
import math
import re
from typing import Any

from google.auth.exceptions import GoogleAuthError
from google.auth.transport.requests import Request
from google.oauth2 import id_token
from requests.exceptions import RequestException
from zwaxo.core.config import get_settings
from zwaxo.identity.account_provisioning import ExternalIdentityData

GOOGLE_PROVIDER = "google"
GOOGLE_ISSUER = "https://accounts.google.com"
NONCE_HASH_PATTERN = re.compile(r"^[a-f0-9]{64}$")


class GoogleIdentityVerificationError(Exception):
    """Raised when a Google identity token cannot be trusted."""


def _is_valid_numeric_date(value: Any) -> bool:
    """Check that a JWT NumericDate is finite and not a boolean."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False

    try:
        return math.isfinite(value)
    except (OverflowError, TypeError, ValueError):
        return False


def _fail() -> None:
    """Raise a generic verification error without exposing token details."""

    raise GoogleIdentityVerificationError("Google identity verification failed.")


def verify_google_id_token(
    token: str,
    *,
    expected_client_id: str,
    expected_nonce_hash: str,
) -> ExternalIdentityData:
    """Verify a Google ID token against one consumed login attempt."""

    settings = get_settings()
    allowed_client_ids = settings.google_oauth_client_id_allowlist

    if not allowed_client_ids:
        raise GoogleIdentityVerificationError(
            "Google authentication is not configured."
        )

    if (
        not isinstance(expected_client_id, str)
        or not expected_client_id.strip()
        or expected_client_id not in allowed_client_ids
    ):
        _fail()

    if not isinstance(token, str) or not token.strip():
        _fail()

    if not isinstance(expected_nonce_hash, str) or not NONCE_HASH_PATTERN.fullmatch(
        expected_nonce_hash
    ):
        _fail()

    try:
        claims: dict[str, Any] = dict(
            id_token.verify_oauth2_token(
                token,
                Request(),
                audience=expected_client_id,
            )
        )
    except (
        GoogleAuthError,
        ValueError,
        TypeError,
        RequestException,
    ):
        _fail()

    issuer = claims.get("iss")
    subject = claims.get("sub")
    nonce = claims.get("nonce")
    audience = claims.get("aud")
    authorized_party = claims.get("azp")
    issued_at = claims.get("iat")
    expires_at = claims.get("exp")
    email = claims.get("email")
    email_verified = claims.get("email_verified")

    if issuer not in {
        GOOGLE_ISSUER,
        "accounts.google.com",
    }:
        _fail()

    if not isinstance(subject, str) or not subject.strip() or len(subject) > 255:
        _fail()

    # The token must belong to the exact client used by this login attempt.
    if not isinstance(audience, str) or audience != expected_client_id:
        _fail()

    # If Google's token includes azp, it must identify the same client.
    if authorized_party is not None and (
        not isinstance(authorized_party, str) or authorized_party != expected_client_id
    ):
        _fail()

    if (
        not _is_valid_numeric_date(issued_at)
        or not _is_valid_numeric_date(expires_at)
        or expires_at <= issued_at
    ):
        _fail()

    if not isinstance(nonce, str) or not nonce:
        _fail()

    actual_nonce_hash = hashlib.sha256(nonce.encode("utf-8")).hexdigest()

    if not hmac.compare_digest(
        actual_nonce_hash,
        expected_nonce_hash,
    ):
        _fail()

    if email_verified is not True:
        raise GoogleIdentityVerificationError(
            "A verified Google email address is required."
        )

    if not isinstance(email, str) or not email.strip():
        _fail()

    normalized_email = email.strip().lower()

    if len(normalized_email) > 255:
        _fail()

    return ExternalIdentityData(
        provider=GOOGLE_PROVIDER,
        issuer=GOOGLE_ISSUER,
        subject=subject,
        email=normalized_email,
        email_verified=True,
    )
