import hashlib

import pytest
from google.auth.exceptions import GoogleAuthError
from zwaxo.core.config import Settings
from zwaxo.identity import google_verification
from zwaxo.identity.google_verification import (
    GOOGLE_ISSUER,
    GoogleIdentityVerificationError,
    verify_google_id_token,
)

EXPECTED_NONCE = "secure-random-login-nonce"
EXPECTED_NONCE_HASH = hashlib.sha256(EXPECTED_NONCE.encode("utf-8")).hexdigest()
EXPECTED_CLIENT_ID = "web-client-id"
OTHER_CLIENT_ID = "android-client-id"


@pytest.fixture
def configured_settings(monkeypatch):
    settings = Settings(
        _env_file=None,
        google_oauth_client_ids=("web-client-id,android-client-id"),
    )

    monkeypatch.setattr(
        google_verification,
        "get_settings",
        lambda: settings,
    )

    return settings


@pytest.fixture
def valid_claims():
    return {
        "iss": GOOGLE_ISSUER,
        "sub": "google-subject-123",
        "aud": EXPECTED_CLIENT_ID,
        "azp": EXPECTED_CLIENT_ID,
        "iat": 1_700_000_000,
        "exp": 1_700_003_600,
        "nonce": EXPECTED_NONCE,
        "email": "User@Example.com",
        "email_verified": True,
    }


def verify(claims=None, **kwargs):
    arguments = {
        "expected_client_id": EXPECTED_CLIENT_ID,
        "expected_nonce_hash": EXPECTED_NONCE_HASH,
    }
    arguments.update(kwargs)

    return verify_google_id_token(
        "test-google-token",
        **arguments,
    )


def mock_google_verification(monkeypatch, claims):
    def fake_verify(token, request, audience):
        assert token == "test-google-token"
        assert audience == EXPECTED_CLIENT_ID
        return claims

    monkeypatch.setattr(
        google_verification.id_token,
        "verify_oauth2_token",
        fake_verify,
    )


def test_valid_google_token_returns_trusted_identity(
    configured_settings,
    valid_claims,
    monkeypatch,
):
    mock_google_verification(monkeypatch, valid_claims)

    identity = verify()

    assert identity.provider == "google"
    assert identity.issuer == GOOGLE_ISSUER
    assert identity.subject == "google-subject-123"
    assert identity.email == "user@example.com"
    assert identity.email_verified is True


def test_google_verification_uses_exact_client_id(
    configured_settings,
    valid_claims,
    monkeypatch,
):
    calls = {}

    def fake_verify(token, request, audience):
        calls["audience"] = audience
        return valid_claims

    monkeypatch.setattr(
        google_verification.id_token,
        "verify_oauth2_token",
        fake_verify,
    )

    verify()

    assert calls["audience"] == EXPECTED_CLIENT_ID


def test_google_verification_rejects_unconfigured_client(
    configured_settings,
):
    with pytest.raises(GoogleIdentityVerificationError):
        verify(expected_client_id="unknown-client-id")


def test_google_verification_rejects_missing_configuration(
    monkeypatch,
):
    settings = Settings(_env_file=None)

    monkeypatch.setattr(
        google_verification,
        "get_settings",
        lambda: settings,
    )

    with pytest.raises(GoogleIdentityVerificationError):
        verify()


@pytest.mark.parametrize(
    "token,client_id,nonce_hash",
    [
        ("", EXPECTED_CLIENT_ID, EXPECTED_NONCE_HASH),
        ("   ", EXPECTED_CLIENT_ID, EXPECTED_NONCE_HASH),
        ("test-google-token", "", EXPECTED_NONCE_HASH),
        ("test-google-token", EXPECTED_CLIENT_ID, ""),
    ],
)
def test_google_verification_rejects_empty_input(
    configured_settings,
    token,
    client_id,
    nonce_hash,
):
    with pytest.raises(GoogleIdentityVerificationError):
        verify_google_id_token(
            token,
            expected_client_id=client_id,
            expected_nonce_hash=nonce_hash,
        )


@pytest.mark.parametrize(
    "nonce_hash",
    [
        "x" * 64,
        "A" * 64,
        "a" * 63,
        "a" * 65,
        None,
        123,
    ],
)
def test_google_verification_rejects_invalid_nonce_hash(
    configured_settings,
    nonce_hash,
):
    with pytest.raises(GoogleIdentityVerificationError):
        verify(expected_nonce_hash=nonce_hash)


@pytest.mark.parametrize(
    "verification_error",
    [
        ValueError("invalid token"),
        GoogleAuthError("verification failed"),
    ],
)
def test_google_verification_rejects_library_verification_errors(
    configured_settings,
    monkeypatch,
    verification_error,
):
    def fake_verify(token, request, audience):
        raise verification_error

    monkeypatch.setattr(
        google_verification.id_token,
        "verify_oauth2_token",
        fake_verify,
    )

    with pytest.raises(GoogleIdentityVerificationError):
        verify()


def test_unexpected_programming_errors_are_not_silenced(
    configured_settings,
    monkeypatch,
):
    def fake_verify(token, request, audience):
        raise RuntimeError("internal verification detail")

    monkeypatch.setattr(
        google_verification.id_token,
        "verify_oauth2_token",
        fake_verify,
    )

    with pytest.raises(
        RuntimeError,
        match="internal verification detail",
    ):
        verify()


@pytest.mark.parametrize(
    "claim,value",
    [
        ("iss", "https://attacker.example.com"),
        ("sub", ""),
        ("sub", None),
        ("nonce", "different-nonce"),
        ("email", ""),
        ("email", None),
        ("email_verified", False),
        ("email_verified", "true"),
    ],
)
def test_google_verification_rejects_invalid_identity_claims(
    configured_settings,
    valid_claims,
    monkeypatch,
    claim,
    value,
):
    claims = valid_claims.copy()
    claims[claim] = value

    mock_google_verification(monkeypatch, claims)

    with pytest.raises(GoogleIdentityVerificationError):
        verify()


def test_google_verification_accepts_legacy_google_issuer(
    configured_settings,
    valid_claims,
    monkeypatch,
):
    claims = valid_claims.copy()
    claims["iss"] = "accounts.google.com"

    mock_google_verification(monkeypatch, claims)

    identity = verify()

    assert identity.issuer == GOOGLE_ISSUER


@pytest.mark.parametrize(
    "audience",
    [
        "unknown-client-id",
        OTHER_CLIENT_ID,
        ["web-client-id", "android-client-id"],
        [],
        None,
    ],
)
def test_google_verification_rejects_invalid_audience(
    configured_settings,
    valid_claims,
    monkeypatch,
    audience,
):
    claims = valid_claims.copy()
    claims["aud"] = audience

    mock_google_verification(monkeypatch, claims)

    with pytest.raises(GoogleIdentityVerificationError):
        verify()


@pytest.mark.parametrize(
    "authorized_party",
    [
        "unknown-client-id",
        OTHER_CLIENT_ID,
        ["web-client-id"],
        "",
    ],
)
def test_google_verification_rejects_invalid_authorized_party(
    configured_settings,
    valid_claims,
    monkeypatch,
    authorized_party,
):
    claims = valid_claims.copy()
    claims["azp"] = authorized_party

    mock_google_verification(monkeypatch, claims)

    with pytest.raises(GoogleIdentityVerificationError):
        verify()


def test_google_verification_accepts_missing_authorized_party(
    configured_settings,
    valid_claims,
    monkeypatch,
):
    claims = valid_claims.copy()
    claims.pop("azp")

    mock_google_verification(monkeypatch, claims)

    identity = verify()

    assert identity.subject == "google-subject-123"


@pytest.mark.parametrize(
    "claim,value",
    [
        ("iat", None),
        ("iat", "1700000000"),
        ("iat", True),
        ("iat", float("nan")),
        ("iat", float("inf")),
        ("exp", None),
        ("exp", "1700003600"),
        ("exp", False),
        ("exp", float("nan")),
        ("exp", float("inf")),
    ],
)
def test_google_verification_rejects_invalid_numeric_dates(
    configured_settings,
    valid_claims,
    monkeypatch,
    claim,
    value,
):
    claims = valid_claims.copy()
    claims[claim] = value

    mock_google_verification(monkeypatch, claims)

    with pytest.raises(GoogleIdentityVerificationError):
        verify()


def test_google_verification_rejects_expiration_before_issuance(
    configured_settings,
    valid_claims,
    monkeypatch,
):
    claims = valid_claims.copy()
    claims["exp"] = claims["iat"]

    mock_google_verification(monkeypatch, claims)

    with pytest.raises(GoogleIdentityVerificationError):
        verify()


def test_google_verification_rejects_subject_longer_than_database_limit(
    configured_settings,
    valid_claims,
    monkeypatch,
):
    claims = valid_claims.copy()
    claims["sub"] = "s" * 256

    mock_google_verification(monkeypatch, claims)

    with pytest.raises(GoogleIdentityVerificationError):
        verify()


def test_google_verification_rejects_email_longer_than_database_limit(
    configured_settings,
    valid_claims,
    monkeypatch,
):
    claims = valid_claims.copy()
    claims["email"] = ("a" * 250) + "@example.com"

    mock_google_verification(monkeypatch, claims)

    with pytest.raises(GoogleIdentityVerificationError):
        verify()


def test_google_verification_rejects_nonce_hash_mismatch(
    configured_settings,
    valid_claims,
    monkeypatch,
):
    claims = valid_claims.copy()
    claims["nonce"] = "another-login-nonce"

    mock_google_verification(monkeypatch, claims)

    with pytest.raises(GoogleIdentityVerificationError):
        verify()


def test_google_verification_rejects_wrong_expected_nonce_hash(
    configured_settings,
    valid_claims,
    monkeypatch,
):
    mock_google_verification(monkeypatch, valid_claims)

    wrong_hash = hashlib.sha256(b"another-login-nonce").hexdigest()

    with pytest.raises(GoogleIdentityVerificationError):
        verify(expected_nonce_hash=wrong_hash)


def test_google_verification_rejects_android_token_for_web_attempt(
    configured_settings,
    valid_claims,
    monkeypatch,
):
    claims = valid_claims.copy()
    claims["aud"] = OTHER_CLIENT_ID
    claims["azp"] = OTHER_CLIENT_ID

    mock_google_verification(monkeypatch, claims)

    with pytest.raises(GoogleIdentityVerificationError):
        verify()
