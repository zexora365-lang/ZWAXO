
from sqlalchemy.orm import Session
from zwaxo.identity.account_provisioning import (
    AccountProvisioningConflictError,
    provision_account,
)
from zwaxo.identity.schemas import RegistrationRequest
from zwaxo.identity.user import User


class RegistrationConflictError(Exception):
    """Raised when a username or email is already registered."""


def register_user(
    db: Session,
    registration: RegistrationRequest,
) -> User:
    """Register a password-based account using shared provisioning."""

    try:
        return provision_account(
            db,
            username=registration.username,
            email=str(registration.email),
            display_name=registration.display_name,
            password=registration.password,
        )

    except AccountProvisioningConflictError as exc:
        raise RegistrationConflictError(str(exc)) from exc
