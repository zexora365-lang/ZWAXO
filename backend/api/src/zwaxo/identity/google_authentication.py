from zwaxo.identity.account_provisioning import ExternalIdentityData
from zwaxo.identity.google_login_attempt_service import (
    ConsumedGoogleLoginAttempt,
)
from zwaxo.identity.google_token_exchange import (
    GoogleTokenExchangeError,
    exchange_google_authorization_code,
)
from zwaxo.identity.google_verification import (
    GoogleIdentityVerificationError,
    verify_google_id_token,
)


class GoogleAuthenticationError(Exception):
    """Raised when a Google authentication flow cannot be completed."""


def authenticate_google_identity(
    authorization_code: str,
    *,
    attempt: ConsumedGoogleLoginAttempt,
    code_verifier: str,
) -> ExternalIdentityData:
    """Exchange and verify a Google authorization code.

    The supplied attempt must already have been consumed successfully.
    No Google token is returned to the caller.
    """

    try:
        token_result = exchange_google_authorization_code(
            authorization_code,
            attempt=attempt,
            code_verifier=code_verifier,
        )

        return verify_google_id_token(
            token_result.id_token,
            expected_client_id=attempt.client_id,
            expected_nonce_hash=attempt.nonce_hash,
        )

    except (
        GoogleTokenExchangeError,
        GoogleIdentityVerificationError,
    ) as exc:
        raise GoogleAuthenticationError("Google authentication failed.") from exc
