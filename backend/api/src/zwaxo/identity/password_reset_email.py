
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class PasswordResetEmail:
    recipient: str
    reset_token: str
    expires_in_minutes: int


class PasswordResetEmailDeliveryError(Exception):
    """Raised when password-reset email delivery fails."""


class PasswordResetEmailSender(Protocol):
    def send_password_reset_email(
        self,
        message: PasswordResetEmail,
    ) -> None:
        """Deliver a password-reset email through a configured provider."""
        ...


class NullPasswordResetEmailSender:
    """Explicit no-op sender for tests and local development only."""

    def send_password_reset_email(
        self,
        message: PasswordResetEmail,
    ) -> None:
        return None


class UnavailablePasswordResetEmailSender:
    """Fail-closed sender for deployments without an email provider."""

    def send_password_reset_email(
        self,
        message: PasswordResetEmail,
    ) -> None:
        raise PasswordResetEmailDeliveryError(
            "Password-reset email delivery is not configured."
        )


def get_password_reset_email_sender() -> PasswordResetEmailSender:
    """Return a fail-closed sender until a real provider is configured."""

    return UnavailablePasswordResetEmailSender()
