
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from zwaxo.identity.credentials import UserCredential
from zwaxo.identity.passwords import hash_password
from zwaxo.identity.schemas import RegistrationRequest
from zwaxo.identity.user import User
from zwaxo.users.privacy import UserPrivacy
from zwaxo.users.profile import UserProfile


class RegistrationConflictError(Exception):
    """Raised when a username or email is already registered."""


def register_user(
    db: Session,
    registration: RegistrationRequest,
) -> User:
    """Create a user, credential, profile, and privacy settings atomically."""

    existing_username = db.scalar(
        select(User.id).where(
            User.username == registration.username
        )
    )

    if existing_username is not None:
        raise RegistrationConflictError(
            "Username is already registered."
        )

    existing_email = db.scalar(
        select(User.id).where(
            User.email == str(registration.email).lower()
        )
    )

    if existing_email is not None:
        raise RegistrationConflictError(
            "Email address is already registered."
        )

    user = User(
        username=registration.username,
        email=str(registration.email).lower(),
    )

    credential = UserCredential(
        password_hash=hash_password(registration.password),
    )

    profile = UserProfile(
        display_name=registration.display_name,
    )

    privacy = UserPrivacy()

    user.credential = credential
    user.profile = profile
    user.privacy = privacy

    try:
        db.add(user)
        db.commit()
        db.refresh(user)
    except IntegrityError as exc:
        db.rollback()
        raise RegistrationConflictError(
            "Username or email address is already registered."
        ) from exc
    except Exception:
        db.rollback()
        raise

    return user
