
from sqlalchemy.orm import Session
from zwaxo.identity.account_provisioning import ExternalIdentityData
from zwaxo.identity.google_native_login_attempt_service import (
    GoogleNativeLoginAttemptError,
    consume_google_native_login_attempt,
)
from zwaxo.identity.google_native_verification import (
    GoogleIdentityVerificationError,
    verify_google_native_id_token,
)
from zwaxo.identity.google_session import (
    GoogleSessionError,
    create_google_session,
)
from zwaxo.identity.user import User


class GoogleNativeAuthenticationError(Exception):
    """Raised when native Google authentication cannot be completed."""


def authenticate_google_native_login(
    db: Session,
    *,
    id_token: str,
    state: str,
    device_name: str | None = None,
    ip_address: str | None = None,
) -> tuple[User, str, int]:
    """Authenticate a native Google login and create a ZWAXO session.

    The state is consumed before token verification. Therefore, failed
    verification also permanently consumes the login attempt.

    Only an already-linked, active Google identity can create a session.
    No account provisioning or identity linking occurs here.
    """

    try:
        attempt = consume_google_native_login_attempt(
            db,
            state=state,
        )

        identity: ExternalIdentityData = verify_google_native_id_token(
            id_token,
            expected_nonce_hash=attempt.nonce_hash,
        )

        return create_google_session(
            db,
            identity=identity,
            device_name=device_name,
            ip_address=ip_address,
        )

    except (
        GoogleNativeLoginAttemptError,
        GoogleIdentityVerificationError,
        GoogleSessionError,
    ) as exc:
        raise GoogleNativeAuthenticationError(
            "Google authentication failed."
        ) from exc
