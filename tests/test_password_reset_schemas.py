
import pytest
from pydantic import ValidationError
from zwaxo.identity.schemas import (
    PasswordResetConfirmRequest,
    PasswordResetRequest,
)


def test_password_reset_request_normalizes_email() -> None:
    request = PasswordResetRequest(
        email="  USER@Example.COM  ",
    )

    assert request.email == "user@example.com"


def test_password_reset_confirmation_accepts_valid_password() -> None:
    request = PasswordResetConfirmRequest(
        token="valid-reset-token",
        new_password="SecurePassword123!",
    )

    assert request.token == "valid-reset-token"
    assert request.new_password == "SecurePassword123!"


@pytest.mark.parametrize(
    "password",
    [
        "shortA1!",
        "lowercasepassword1!",
        "UPPERCASEPASSWORD1!",
        "NoNumbersHere!!",
        "NoSpecialCharacter123",
        "ThisPasswordIsDefinitelyTooLong123!",
    ],
)
def test_password_reset_confirmation_rejects_weak_passwords(
    password: str,
) -> None:
    with pytest.raises(ValidationError):
        PasswordResetConfirmRequest(
            token="valid-reset-token",
            new_password=password,
        )


def test_password_reset_confirmation_rejects_empty_token() -> None:
    with pytest.raises(ValidationError):
        PasswordResetConfirmRequest(
            token="",
            new_password="SecurePassword123!",
        )


def test_password_reset_confirmation_rejects_missing_token() -> None:
    with pytest.raises(ValidationError):
        PasswordResetConfirmRequest(
            new_password="SecurePassword123!",
        )
