from datetime import UTC, datetime
from uuid import uuid4

import pytest
from zwaxo.identity import google_authentication as service
from zwaxo.identity.account_provisioning import ExternalIdentityData
from zwaxo.identity.google_authentication import (
    GoogleAuthenticationError,
    authenticate_google_identity,
)
from zwaxo.identity.google_login_attempt_service import (
    ConsumedGoogleLoginAttempt,
)
from zwaxo.identity.google_token_exchange import (
    GoogleTokenExchangeError,
    GoogleTokenExchangeResult,
)
from zwaxo.identity.google_verification import (
    GoogleIdentityVerificationError,
)

AUTHORIZATION_CODE = "test-authorization-code"
CODE_VERIFIER = "A" * 43
CLIENT_ID = "android-client-id"
NONCE_HASH = "a" * 64

VERIFIED_IDENTITY = ExternalIdentityData(
    provider="google",
    issuer="https://accounts.google.com",
    subject="google-subject-123",
    email="user@example.com",
    email_verified=True,
)


@pytest.fixture
def consumed_attempt():
    return ConsumedGoogleLoginAttempt(
        attempt_id=uuid4(),
        nonce_hash=NONCE_HASH,
        client_id=CLIENT_ID,
        redirect_uri="com.zwaxo.mobile:/oauth2redirect",
        consumed_at=datetime.now(UTC),
    )


def test_google_authentication_exchanges_and_verifies_identity(
    consumed_attempt,
    monkeypatch,
):
    calls = {}

    def fake_exchange(
        authorization_code,
        *,
        attempt,
        code_verifier,
    ):
        calls["exchange"] = {
            "authorization_code": authorization_code,
            "attempt": attempt,
            "code_verifier": code_verifier,
        }

        return GoogleTokenExchangeResult(
            id_token="private-google-id-token",
        )

    def fake_verify(
        token,
        *,
        expected_client_id,
        expected_nonce_hash,
    ):
        calls["verification"] = {
            "token": token,
            "expected_client_id": expected_client_id,
            "expected_nonce_hash": expected_nonce_hash,
        }

        return VERIFIED_IDENTITY

    monkeypatch.setattr(
        service,
        "exchange_google_authorization_code",
        fake_exchange,
    )

    monkeypatch.setattr(
        service,
        "verify_google_id_token",
        fake_verify,
    )

    identity = authenticate_google_identity(
        AUTHORIZATION_CODE,
        attempt=consumed_attempt,
        code_verifier=CODE_VERIFIER,
    )

    assert identity == VERIFIED_IDENTITY

    assert calls["exchange"] == {
        "authorization_code": AUTHORIZATION_CODE,
        "attempt": consumed_attempt,
        "code_verifier": CODE_VERIFIER,
    }

    assert calls["verification"] == {
        "token": "private-google-id-token",
        "expected_client_id": CLIENT_ID,
        "expected_nonce_hash": NONCE_HASH,
    }


def test_exchange_failure_returns_generic_authentication_error(
    consumed_attempt,
    monkeypatch,
):
    def fake_exchange(*args, **kwargs):
        raise GoogleTokenExchangeError("private exchange failure")

    monkeypatch.setattr(
        service,
        "exchange_google_authorization_code",
        fake_exchange,
    )

    with pytest.raises(
        GoogleAuthenticationError,
        match="Google authentication failed.",
    ):
        authenticate_google_identity(
            AUTHORIZATION_CODE,
            attempt=consumed_attempt,
            code_verifier=CODE_VERIFIER,
        )


def test_identity_verification_failure_returns_generic_error(
    consumed_attempt,
    monkeypatch,
):
    monkeypatch.setattr(
        service,
        "exchange_google_authorization_code",
        lambda *args, **kwargs: GoogleTokenExchangeResult(
            id_token="private-google-id-token",
        ),
    )

    def fake_verify(*args, **kwargs):
        raise GoogleIdentityVerificationError("private verification failure")

    monkeypatch.setattr(
        service,
        "verify_google_id_token",
        fake_verify,
    )

    with pytest.raises(
        GoogleAuthenticationError,
        match="Google authentication failed.",
    ):
        authenticate_google_identity(
            AUTHORIZATION_CODE,
            attempt=consumed_attempt,
            code_verifier=CODE_VERIFIER,
        )


def test_exchange_failure_does_not_call_identity_verification(
    consumed_attempt,
    monkeypatch,
):
    verification_called = False

    def fake_exchange(*args, **kwargs):
        raise GoogleTokenExchangeError("exchange failed")

    def fake_verify(*args, **kwargs):
        nonlocal verification_called
        verification_called = True
        return VERIFIED_IDENTITY

    monkeypatch.setattr(
        service,
        "exchange_google_authorization_code",
        fake_exchange,
    )

    monkeypatch.setattr(
        service,
        "verify_google_id_token",
        fake_verify,
    )

    with pytest.raises(GoogleAuthenticationError):
        authenticate_google_identity(
            AUTHORIZATION_CODE,
            attempt=consumed_attempt,
            code_verifier=CODE_VERIFIER,
        )

    assert verification_called is False


def test_unexpected_programming_errors_are_not_silenced(
    consumed_attempt,
    monkeypatch,
):
    def fake_exchange(*args, **kwargs):
        raise RuntimeError("internal programming error")

    monkeypatch.setattr(
        service,
        "exchange_google_authorization_code",
        fake_exchange,
    )

    with pytest.raises(
        RuntimeError,
        match="internal programming error",
    ):
        authenticate_google_identity(
            AUTHORIZATION_CODE,
            attempt=consumed_attempt,
            code_verifier=CODE_VERIFIER,
        )
