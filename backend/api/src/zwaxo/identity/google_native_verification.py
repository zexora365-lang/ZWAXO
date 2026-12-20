
import hashlib
import hmac
from typing import Any

from zwaxo.core.config import get_settings
from zwaxo.identity.account_provisioning import ExternalIdentityData
from zwaxo.identity.google_verification import (
    GOOGLE_ISSUER,
    NONCE_HASH_PATTERN,
    GoogleAuthError,
    GoogleIdentityVerificationError,
    Request,
    RequestException,
    _fail,
    _is_valid_numeric_date,
    id_token,
)


def verify_google_native_id_token(
    token: str,
    *,
    expected_nonce_hash: str,
) -> ExternalIdentityData:
    """Verify a Google ID token issued for the native Android login flow."""

    settings = get_settings()

    server_client_id = settings.google_oauth_server_client_id
    android_client_ids = settings.google_oauth_android_client_id_allowlist

    if not server_client_id or not android_client_ids:
        raise GoogleIdentityVerificationError(
            "Google native authentication is not configured."
        )

    if server_client_id not in settings.google_oauth_client_id_allowlist:
        _fail()

    if not isinstance(token, str) or not token.strip():
        _fail()

    if (
        not isinstance(expected_nonce_hash, str)
        or not NONCE_HASH_PATTERN.fullmatch(expected_nonce_hash)
    ):
        _fail()

    try:
        claims: dict[str, Any] = dict(
            id_token.verify_oauth2_token(
                token,
                Request(),
                audience=server_client_id,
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
    issued_at = claims.get("iat")
    expires_at = claims.get("exp")
    email = claims.get("email")
    email_verified = claims.get("email_verified")

    if issuer not in {
        GOOGLE_ISSUER,
        "accounts.google.com",
    }:
        _fail()

    if (
        not isinstance(subject, str)
        or not subject.strip()
        or len(subject) > 255
    ):
        _fail()

    if not isinstance(audience, str) or audience != server_client_id:
        _fail()

    if "azp" in claims:
        authorized_party = claims["azp"]

        if (
            not isinstance(authorized_party, str)
            or authorized_party not in android_client_ids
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

    actual_nonce_hash = hashlib.sha256(
        nonce.encode("utf-8")
    ).hexdigest()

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
        provider="google",
        issuer=GOOGLE_ISSUER,
        subject=subject,
        email=normalized_email,
        email_verified=True,
    )
