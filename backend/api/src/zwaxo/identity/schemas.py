
import re
from datetime import datetime
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    field_validator,
)


def validate_password_strength(value: str) -> str:
    """Enforce ZWAXO's shared password-strength policy."""

    requirements = {
        "uppercase letter": r"[A-Z]",
        "lowercase letter": r"[a-z]",
        "number": r"[0-9]",
        "special character": r"[^A-Za-z0-9]",
    }

    missing = [
        description
        for description, pattern in requirements.items()
        if not re.search(pattern, value)
    ]

    if missing:
        raise ValueError(
            "Password must contain at least one "
            + ", ".join(missing)
            + "."
        )

    return value


class RegistrationRequest(BaseModel):
    username: Annotated[str, Field(min_length=3, max_length=30)]
    email: EmailStr
    password: Annotated[str, Field(min_length=12, max_length=23)]
    display_name: Annotated[str, Field(min_length=1, max_length=80)]

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        value = value.strip().lower()

        if not re.fullmatch(r"[a-z0-9_]+", value):
            raise ValueError(
                "Username may contain only lowercase letters, "
                "numbers, and underscores."
            )

        return value

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return str(value).strip().lower()

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return validate_password_strength(value)

    @field_validator("display_name")
    @classmethod
    def validate_display_name(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Display name cannot be empty.")

        return value


class PasswordChangeRequest(BaseModel):
    current_password: Annotated[
        str,
        Field(min_length=1, max_length=128),
    ]
    new_password: Annotated[
        str,
        Field(min_length=12, max_length=23),
    ]

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, value: str) -> str:
        return validate_password_strength(value)


class PasswordResetRequest(BaseModel):
    email: EmailStr

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return str(value).strip().lower()


class PasswordResetConfirmRequest(BaseModel):
    token: Annotated[str, Field(min_length=1, max_length=128)]
    new_password: Annotated[
        str,
        Field(min_length=12, max_length=23),
    ]

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, value: str) -> str:
        return validate_password_strength(value)


class RegistrationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    username: str
    email: EmailStr
    display_name: str
    is_active: bool


class LoginRequest(BaseModel):
    identifier: Annotated[str, Field(min_length=3, max_length=255)]
    password: Annotated[str, Field(min_length=1, max_length=128)]
    device_name: Annotated[str | None, Field(max_length=255)] = None

    @field_validator("identifier")
    @classmethod
    def normalize_identifier(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Username or email is required.")

        return value


class AuthenticatedUserResponse(BaseModel):
    id: str
    username: str
    email: EmailStr
    display_name: str
    is_active: bool


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int
    user: AuthenticatedUserResponse


class SessionResponse(BaseModel):
    id: str
    device_name: str | None
    created_at: datetime
    expires_at: datetime
    is_current: bool


class SessionListResponse(BaseModel):
    sessions: list[SessionResponse]


class SecurityActivityResponse(BaseModel):
    id: str
    event_type: str
    device_name: str | None
    created_at: datetime


class SecurityActivityListResponse(BaseModel):
    events: list[SecurityActivityResponse]
    limit: int
    offset: int
    has_more: bool
