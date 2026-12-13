
import pytest
from pydantic import ValidationError
from zwaxo.identity.schemas import RegistrationRequest


def make_registration(password: str) -> dict[str, str]:
    return {
        "username": "test_user",
        "email": "test@example.com",
        "password": password,
        "display_name": "Test User",
    }


def test_strong_password_is_accepted() -> None:
    registration = RegistrationRequest(
        **make_registration("Strong-Password-123!")
    )

    assert registration.password == "Strong-Password-123!"


@pytest.mark.parametrize(
    "password",
    [
        "Short-1!",
        "ThisPasswordIsMuchTooLong123!",
        "lowercase-123!",
        "UPPERCASE-123!",
        "NoNumbers-Strong!",
        "NoSpecialChars123",
    ],
)
def test_weak_password_is_rejected(password: str) -> None:
    with pytest.raises(ValidationError):
        RegistrationRequest(**make_registration(password))


def test_password_with_exactly_23_characters_is_accepted() -> None:
    password = "Strong-Password-123!ABC"

    assert len(password) == 23

    registration = RegistrationRequest(
        **make_registration(password)
    )

    assert registration.password == password


def test_password_over_23_characters_is_rejected() -> None:
    password = "Strong-Password-123!ABCD"

    assert len(password) == 24

    with pytest.raises(ValidationError):
        RegistrationRequest(**make_registration(password))
