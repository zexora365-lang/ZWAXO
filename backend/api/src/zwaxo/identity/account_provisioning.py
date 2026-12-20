import re
from dataclasses import dataclass

from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from zwaxo.identity.credentials import UserCredential
from zwaxo.identity.external_identity import UserExternalIdentity
from zwaxo.identity.passwords import hash_password
from zwaxo.identity.schemas import validate_password_strength
from zwaxo.identity.user import User
from zwaxo.users.privacy import UserPrivacy
from zwaxo.users.profile import UserProfile


class AccountProvisioningConflictError(Exception):
    """Raised when account provisioning encounters an identity conflict."""


@dataclass(frozen=True)
class ExternalIdentityData:
    """Validated external identity information supplied by an identity provider."""

    provider: str
    issuer: str
    subject: str
    email: str | None = None
    email_verified: bool = False


_email_adapter = TypeAdapter(EmailStr)


def _normalize_email(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError("Email address must be text.")

    try:
        return str(_email_adapter.validate_python(value.strip())).lower()
    except ValidationError as exc:
        raise ValueError("Email address is invalid.") from exc


def _validate_username(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError("Username must be text.")

    normalized = value.strip().lower()

    if not 3 <= len(normalized) <= 30:
        raise ValueError("Username must contain between 3 and 30 characters.")

    if not re.fullmatch(r"[a-z0-9_]+", normalized):
        raise ValueError(
            "Username may contain only lowercase letters, numbers, and underscores."
        )

    return normalized


def _validate_display_name(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError("Display name must be text.")

    normalized = value.strip()

    if not 1 <= len(normalized) <= 80:
        raise ValueError("Display name must contain between 1 and 80 characters.")

    return normalized


def _validate_password(value: str) -> None:
    if not isinstance(value, str):
        raise TypeError("Password must be text.")

    if not 12 <= len(value) <= 23:
        raise ValueError("Password must contain between 12 and 23 characters.")

    validate_password_strength(value)


def _validate_external_identity(
    identity: ExternalIdentityData,
) -> ExternalIdentityData:
    if not isinstance(identity, ExternalIdentityData):
        raise TypeError("External identity data is invalid.")

    if not isinstance(identity.email_verified, bool):
        raise TypeError("External email verification status is invalid.")

    values = {
        "provider": identity.provider,
        "issuer": identity.issuer,
        "subject": identity.subject,
    }

    normalized: dict[str, str] = {}

    limits = {
        "provider": 32,
        "issuer": 255,
        "subject": 255,
    }

    for field, value in values.items():
        if not isinstance(value, str):
            raise TypeError(f"External identity {field} must be text.")

        cleaned = value.strip()

        if not cleaned:
            raise ValueError(f"External identity {field} cannot be empty.")

        if len(cleaned) > limits[field]:
            raise ValueError(f"External identity {field} is too long.")

        normalized[field] = cleaned

    normalized["provider"] = normalized["provider"].lower()

    external_email = None

    if identity.email is not None:
        external_email = _normalize_email(identity.email)

    if identity.email_verified and external_email is None:
        raise ValueError("A verified external email address is required.")

    return ExternalIdentityData(
        provider=normalized["provider"],
        issuer=normalized["issuer"],
        subject=normalized["subject"],
        email=external_email,
        email_verified=identity.email_verified,
    )


def provision_account(
    db: Session,
    *,
    username: str,
    email: str,
    display_name: str,
    password: str | None = None,
    external_identity: ExternalIdentityData | None = None,
    commit: bool = True,
) -> User:
    """Create a user and related records.

    By default, this function commits its own transaction, preserving
    existing registration behavior.

    Set commit=False when a caller needs to combine account creation
    with additional security-sensitive database operations. The caller
    then owns commit and rollback.
    """

    if not isinstance(commit, bool):
        raise TypeError("Commit must be a boolean.")

    normalized_username = _validate_username(username)
    normalized_email = _normalize_email(email)
    normalized_display_name = _validate_display_name(display_name)

    if password is None and external_identity is None:
        raise ValueError("An account requires a password or an external identity.")

    if password is not None:
        _validate_password(password)

    validated_identity = (
        _validate_external_identity(external_identity)
        if external_identity is not None
        else None
    )

    try:
        existing_username = db.scalar(
            select(User.id).where(func.lower(User.username) == normalized_username)
        )

        if existing_username is not None:
            raise AccountProvisioningConflictError("Username is already registered.")

        existing_email = db.scalar(
            select(User.id).where(func.lower(User.email) == normalized_email)
        )

        if existing_email is not None:
            raise AccountProvisioningConflictError(
                "Email address is already registered."
            )

        if validated_identity is not None:
            existing_identity = db.scalar(
                select(UserExternalIdentity.id).where(
                    UserExternalIdentity.provider == validated_identity.provider,
                    UserExternalIdentity.issuer == validated_identity.issuer,
                    UserExternalIdentity.subject == validated_identity.subject,
                )
            )

            if existing_identity is not None:
                raise AccountProvisioningConflictError(
                    "External identity is already associated with an account."
                )

        user = User(
            username=normalized_username,
            email=normalized_email,
        )

        user.profile = UserProfile(
            display_name=normalized_display_name,
        )

        user.privacy = UserPrivacy()

        if password is not None:
            user.credential = UserCredential(
                password_hash=hash_password(password),
            )

        if validated_identity is not None:
            user.external_identities.append(
                UserExternalIdentity(
                    provider=validated_identity.provider,
                    issuer=validated_identity.issuer,
                    subject=validated_identity.subject,
                    email=validated_identity.email,
                    email_verified=validated_identity.email_verified,
                )
            )

        db.add(user)
        db.flush()

        if commit:
            db.commit()
            db.refresh(user)

        return user

    except AccountProvisioningConflictError:
        db.rollback()
        raise

    except IntegrityError as exc:
        db.rollback()
        raise AccountProvisioningConflictError(
            "Account details conflict with an existing record."
        ) from exc

    except Exception:
        db.rollback()
        raise
