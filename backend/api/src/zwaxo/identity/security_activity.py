
from sqlalchemy import select
from sqlalchemy.orm import Session
from zwaxo.identity.security_event import UserSecurityEvent


def list_security_activity(
    db: Session,
    user_id,
    *,
    limit: int = 20,
    offset: int = 0,
) -> tuple[list[UserSecurityEvent], bool]:
    """Return a user's security events and whether another page exists.

    The query is restricted to the supplied user ID.
    The extra row is used to calculate has_more without a COUNT query.
    """

    if not 1 <= limit <= 100:
        raise ValueError("Limit must be between 1 and 100.")

    if not 0 <= offset <= 10000:
        raise ValueError("Offset must be between 0 and 10000.")

    statement = (
        select(UserSecurityEvent)
        .where(UserSecurityEvent.user_id == user_id)
        .order_by(
            UserSecurityEvent.created_at.desc(),
            UserSecurityEvent.id.desc(),
        )
        .offset(offset)
        .limit(limit + 1)
    )

    events = list(db.scalars(statement).all())

    has_more = len(events) > limit

    return events[:limit], has_more
