
from datetime import UTC, datetime
from unittest.mock import Mock
from uuid import uuid4

import pytest
from zwaxo.identity.account_provisioning import ExternalIdentityData
from zwaxo.identity.google_native_authentication import (
    GoogleNativeAuthenticationError,
    authenticate_google_native_login,
)
from zwaxo.identity.google_native_login_attempt_service import (
    ConsumedGoogleNativeLoginAttempt,
    GoogleNativeLoginAttemptError,
)
from zwaxo.identity.google_native_verification import (
    GoogleIdentityVerificationError,
)
from zwaxo.identity.google_session import GoogleSessionError


@pytest.fixture
def consumed_attempt():
    return ConsumedGoogleNativeLoginAttempt(
        attempt_id=uuid4(),
        nonce_hash="a" * 64,
        expires_at=datetime.now(UTC),
    )


@pytest.fixture
def google_identity():
    return ExternalIdentityData(
        provider="google",
        issuer="https://accounts.google.com",
        subject="google-subject-001",
        email="google@example.com",
        email_verified=True,
    )


@pytest.fixture
def successful_dependencies(monkeypatch, consumed_attempt, google_identity):
    from zwaxo.identity import google_native_authentication as service

    user = Mock()
    expected_result = (user, "access-token-example", 1800)

    consume = Mock(return_value=consumed_attempt)
    verify = Mock(return_value=google_identity)
    create_session = Mock(return_value=expected_result)

    monkeypatch.setattr(
        service,
        "consume_google_native_login_attempt",
        consume,
    )
    monkeypatch.setattr(
        service,
        "verify_google_native_id_token",
        verify,
    )
    monkeypatch.setattr(
        service,
        "create_google_session",
        create_session,
    )

    return {
        "consume": consume,
        "verify": verify,
        "create_session": create_session,
        "attempt": consumed_attempt,
        "identity": google_identity,
        "result": expected_result,
    }


def test_native_authentication_creates_session_for_verified_identity(
    successful_dependencies,
):
    dependencies = successful_dependencies

    result = authenticate_google_native_login(
        Mock(),
        id_token="google-id-token",
        state="valid-state",
        device_name="ZWAXO Android",
        ip_address="127.0.0.1",
    )

    assert result == dependencies["result"]

    dependencies["consume"].assert_called_once_with(
        dependencies["consume"].call_args.args[0]
        if dependencies["consume"].call_args.args
        else dependencies["create_session"].call_args.args[0]
        if dependencies["create_session"].call_args.args
        else Mock(),
        state="valid-state",
    )


def test_native_authentication_passes_token_and_stored_nonce_hash(
    successful_dependencies,
):
    dependencies = successful_dependencies

    db = Mock()

    authenticate_google_native_login(
        db,
        id_token="google-id-token",
        state="valid-state",
    )

    dependencies["verify"].assert_called_once_with(
        "google-id-token",
        expected_nonce_hash=dependencies["attempt"].nonce_hash,
    )


def test_native_authentication_passes_verified_identity_to_session(
    successful_dependencies,
):
    dependencies = successful_dependencies

    db = Mock()

    authenticate_google_native_login(
        db,
        id_token="google-id-token",
        state="valid-state",
        device_name="Pixel",
        ip_address="192.0.2.10",
    )

    dependencies["create_session"].assert_called_once_with(
        db,
        identity=dependencies["identity"],
        device_name="Pixel",
        ip_address="192.0.2.10",
    )


def test_invalid_attempt_is_rejected_without_verification(
    monkeypatch,
):
    from zwaxo.identity import google_native_authentication as service

    consume = Mock(
        side_effect=GoogleNativeLoginAttemptError("Invalid attempt.")
    )
    verify = Mock()
    create_session = Mock()

    monkeypatch.setattr(
        service,
        "consume_google_native_login_attempt",
        consume,
    )
    monkeypatch.setattr(
        service,
        "verify_google_native_id_token",
        verify,
    )
    monkeypatch.setattr(
        service,
        "create_google_session",
        create_session,
    )

    with pytest.raises(GoogleNativeAuthenticationError):
        authenticate_google_native_login(
            Mock(),
            id_token="google-id-token",
            state="invalid-state",
        )

    verify.assert_not_called()
    create_session.assert_not_called()


def test_invalid_google_token_is_rejected_without_session(
    monkeypatch,
    consumed_attempt,
):
    from zwaxo.identity import google_native_authentication as service

    consume = Mock(return_value=consumed_attempt)
    verify = Mock(
        side_effect=GoogleIdentityVerificationError("Invalid token.")
    )
    create_session = Mock()

    monkeypatch.setattr(
        service,
        "consume_google_native_login_attempt",
        consume,
    )
    monkeypatch.setattr(
        service,
        "verify_google_native_id_token",
        verify,
    )
    monkeypatch.setattr(
        service,
        "create_google_session",
        create_session,
    )

    with pytest.raises(GoogleNativeAuthenticationError):
        authenticate_google_native_login(
            Mock(),
            id_token="invalid-google-token",
            state="valid-state",
        )

    consume.assert_called_once()
    verify.assert_called_once()
    create_session.assert_not_called()


def test_unlinked_or_inactive_google_account_is_rejected(
    monkeypatch,
    consumed_attempt,
    google_identity,
):
    from zwaxo.identity import google_native_authentication as service

    consume = Mock(return_value=consumed_attempt)
    verify = Mock(return_value=google_identity)
    create_session = Mock(
        side_effect=GoogleSessionError("Google authentication failed.")
    )

    monkeypatch.setattr(
        service,
        "consume_google_native_login_attempt",
        consume,
    )
    monkeypatch.setattr(
        service,
        "verify_google_native_id_token",
        verify,
    )
    monkeypatch.setattr(
        service,
        "create_google_session",
        create_session,
    )

    with pytest.raises(GoogleNativeAuthenticationError):
        authenticate_google_native_login(
            Mock(),
            id_token="google-id-token",
            state="valid-state",
        )

    consume.assert_called_once()
    verify.assert_called_once()
    create_session.assert_called_once()


def test_native_authentication_does_not_provision_or_link_accounts(
    successful_dependencies,
):
    from zwaxo.identity import google_native_authentication as service

    assert not hasattr(service, "provision_account")
    assert not hasattr(service, "link_external_identity")

    authenticate_google_native_login(
        Mock(),
        id_token="google-id-token",
        state="valid-state",
    )

    successful_dependencies["create_session"].assert_called_once()


def test_native_authentication_returns_session_result_unchanged(
    successful_dependencies,
):
    expected_result = successful_dependencies["result"]

    result = authenticate_google_native_login(
        Mock(),
        id_token="google-id-token",
        state="valid-state",
    )

    assert result[0] is expected_result[0]
    assert result[1] == expected_result[1]
    assert result[2] == expected_result[2]
