import re
from dataclasses import dataclass

import requests
from zwaxo.core.config import get_settings
from zwaxo.identity.google_login_attempt_service import (
    ConsumedGoogleLoginAttempt,
)

GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_TOKEN_TIMEOUT = (3.05, 10.0)
MAX_AUTHORIZATION_CODE_LENGTH = 4096
MAX_ID_TOKEN_LENGTH = 16384
PKCE_VERIFIER_PATTERN = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")


class GoogleTokenExchangeError(Exception):
    """Raised when Google's authorization-code exchange fails."""


@dataclass(frozen=True)
class GoogleTokenExchangeResult:
    """Minimal token-exchange result required by identity verification."""

    id_token: str


def exchange_google_authorization_code(
    authorization_code: str,
    *,
    attempt: ConsumedGoogleLoginAttempt,
    code_verifier: str,
) -> GoogleTokenExchangeResult:
    """Exchange a code belonging to a consumed, PKCE-protected attempt."""

    settings = get_settings()

    if (
        not isinstance(authorization_code, str)
        or not authorization_code.strip()
        or len(authorization_code) > MAX_AUTHORIZATION_CODE_LENGTH
    ):
        raise GoogleTokenExchangeError("Google authorization-code exchange failed.")

    if (
        not isinstance(code_verifier, str)
        or PKCE_VERIFIER_PATTERN.fullmatch(code_verifier) is None
    ):
        raise GoogleTokenExchangeError("Google authorization-code exchange failed.")

    if (
        not isinstance(attempt.client_id, str)
        or not attempt.client_id
        or not isinstance(attempt.redirect_uri, str)
        or not attempt.redirect_uri
        or (
            attempt.client_id,
            attempt.redirect_uri,
        )
        not in settings.google_oauth_client_redirect_allowlist
    ):
        raise GoogleTokenExchangeError("Google authorization-code exchange failed.")

    form_data = {
        "grant_type": "authorization_code",
        "code": authorization_code,
        "client_id": attempt.client_id,
        "redirect_uri": attempt.redirect_uri,
        "code_verifier": code_verifier,
    }

    if attempt.client_id == settings.google_oauth_web_client_id:
        secret = settings.google_oauth_web_client_secret

        if secret is None:
            raise GoogleTokenExchangeError("Google authorization-code exchange failed.")

        form_data["client_secret"] = secret.get_secret_value()

    try:
        response = requests.post(
            GOOGLE_TOKEN_ENDPOINT,
            data=form_data,
            headers={"Accept": "application/json"},
            timeout=GOOGLE_TOKEN_TIMEOUT,
            allow_redirects=False,
        )

        if response.status_code != 200:
            raise GoogleTokenExchangeError("Google authorization-code exchange failed.")

        if (
            "application/json"
            not in response.headers.get(
                "Content-Type",
                "",
            ).lower()
        ):
            raise GoogleTokenExchangeError("Google authorization-code exchange failed.")

        payload = response.json()

    except requests.RequestException as exc:
        raise GoogleTokenExchangeError(
            "Google authorization-code exchange failed."
        ) from exc

    except ValueError as exc:
        raise GoogleTokenExchangeError(
            "Google authorization-code exchange failed."
        ) from exc

    if not isinstance(payload, dict):
        raise GoogleTokenExchangeError("Google authorization-code exchange failed.")

    id_token = payload.get("id_token")

    if (
        not isinstance(id_token, str)
        or not id_token.strip()
        or len(id_token) > MAX_ID_TOKEN_LENGTH
    ):
        raise GoogleTokenExchangeError("Google authorization-code exchange failed.")

    return GoogleTokenExchangeResult(id_token=id_token)
