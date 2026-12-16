
from datetime import datetime
from typing import Final
from uuid import UUID

from sqlalchemy.orm import Session
from zwaxo.identity.security_event import UserSecurityEvent

LOGIN_SUCCEEDED: Final = "login_succeeded"
LOGIN_FAILED: Final = "login_failed"
LOGOUT: Final = "logout"
SESSION_REVOKED: Final = "session_revoked"
PASSWORD_CHANGED: Final = "password_changed"
PASSWORD_RESET: Final = "password_reset"

ALLOWED_EVENT_TYPES: Final[frozenset[str]] = frozenset(
    {
        LOGIN_SUCCEEDED,
        LOGIN_FAILED,
        LOGOUT,
        SESSION_REVOKED,
        PASSWORD_CHANGED,
        PASSWORD_RESET,
    }
)


class InvalidSecurityEventError(ValueError):
    """Raised when an unsupported security event is requested."""


def record_security_event(
    db: Session,
    *,
    user_id: UUID,
    event_type: str,
    ip_address: str | None = None,
    device_name: str | None = None,
    occurred_at: datetime | None = None,
) -> UserSecurityEvent:
    """Add a validated security event to the current transaction.

    This function deliberately does not commit. The caller must commit
    the event together with the security-sensitive action it describes.
    """

    if event_type not in ALLOWED_EVENT_TYPES:
        raise InvalidSecurityEventError("Unsupported security event type.")

    normalized_ip = ip_address.strip() if ip_address else None
    normalized_device = device_name.strip() if device_name else None

    if normalized_ip == "":
        normalized_ip = None

    if normalized_device == "":
        normalized_device = None

    if normalized_ip is not None and len(normalized_ip) > 45:
        raise ValueError("IP address exceeds the supported length.")

    if normalized_device is not None and len(normalized_device) > 255:
        raise ValueError("Device name exceeds the supported length.")

    event = UserSecurityEvent(
        user_id=user_id,
        event_type=event_type,
        ip_address=normalized_ip,
        device_name=normalized_device,
    )

    if occurred_at is not None:
        event.created_at = occurred_at

    db.add(event)

    return event
