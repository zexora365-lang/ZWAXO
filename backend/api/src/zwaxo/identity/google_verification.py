
import hmac
import math
from typing import Any

from google.auth.exceptions import GoogleAuthError
from google.auth.transport.requests import Request
from google.oauth2 import id_token
from requests.exceptions import RequestException
from zwaxo.core.config import get_settings
from zwaxo.identity.account_provisioning import ExternalIdentityData

GOOGLE_PROVIDER = "google"
GOOGLE_ISSUER = "https://accounts.google.com"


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


def verify_google_id_token(
    token: str,
    *,
    expected_nonce: str,
) -> ExternalIdentityData:
    """Verify a Google ID token and return trusted identity claims."""

    settings = get_settings()
    allowed_client_ids = list(
        settings.google_oauth_client_id_allowlist
    )

    if not allowed_client_ids:
        raise GoogleIdentityVerificationError(
            "Google authentication is not configured."
        )

    if not isinstance(token, str) or not token.strip():
        raise GoogleIdentityVerificationError(
            "Google identity verification failed."
        )

    if not isinstance(expected_nonce, str) or not expected_nonce:
        raise GoogleIdentityVerificationError(
            "Google identity verification failed."
        )

    try:
        claims: dict[str, Any] = dict(
            id_token.verify_oauth2_token(
                token,
                Request(),
                audience=allowed_client_ids,
            )
        )
    except (
        GoogleAuthError,
        ValueError,
        TypeError,
        RequestException,
    ):
        raise GoogleIdentityVerificationError(
            "Google identity verification failed."
        ) from None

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
        raise GoogleIdentityVerificationError(
            "Google identity verification failed."
        )

    if not isinstance(subject, str) or not subject.strip():
        raise GoogleIdentityVerificationError(
            "Google identity verification failed."
        )

    if len(subject) > 255:
        raise GoogleIdentityVerificationError(
            "Google identity verification failed."
        )

    # This implementation intentionally accepts one audience only.
    if (
        not isinstance(audience, str)
        or audience not in allowed_client_ids
    ):
        raise GoogleIdentityVerificationError(
            "Google identity verification failed."
        )

    # If azp is supplied, it must identify the same approved client.
    if authorized_party is not None and (
        not isinstance(authorized_party, str)
        or authorized_party != audience
        or authorized_party not in allowed_client_ids
    ):
        raise GoogleIdentityVerificationError(
            "Google identity verification failed."
        )

    if (
        not _is_valid_numeric_date(issued_at)
        or not _is_valid_numeric_date(expires_at)
        or expires_at <= issued_at
    ):
        raise GoogleIdentityVerificationError(
            "Google identity verification failed."
        )

    if not isinstance(nonce, str) or not hmac.compare_digest(
        nonce,
        expected_nonce,
    ):
        raise GoogleIdentityVerificationError(
            "Google identity verification failed."
        )

    if email_verified is not True:
        raise GoogleIdentityVerificationError(
            "A verified Google email address is required."
        )

    if not isinstance(email, str) or not email.strip():
        raise GoogleIdentityVerificationError(
            "Google identity verification failed."
        )

    normalized_email = email.strip().lower()

    if len(normalized_email) > 255:
        raise GoogleIdentityVerificationError(
            "Google identity verification failed."
        )

    return ExternalIdentityData(
        provider=GOOGLE_PROVIDER,
        issuer=GOOGLE_ISSUER,
        subject=subject,
        email=normalized_email,
        email_verified=True,
    )
