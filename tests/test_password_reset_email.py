
from zwaxo.identity.password_reset_email import (
    NullPasswordResetEmailSender,
    PasswordResetEmail,
)


def test_password_reset_email_message() -> None:
    message = PasswordResetEmail(
        recipient="user@example.com",
        reset_token="test-reset-token",
        expires_in_minutes=15,
    )

    assert message.recipient == "user@example.com"
    assert message.reset_token == "test-reset-token"
    assert message.expires_in_minutes == 15


def test_null_email_sender_does_not_raise() -> None:
    sender = NullPasswordResetEmailSender()

    message = PasswordResetEmail(
        recipient="user@example.com",
        reset_token="test-reset-token",
        expires_in_minutes=15,
    )

    result = sender.send_password_reset_email(message)

    assert result is None
