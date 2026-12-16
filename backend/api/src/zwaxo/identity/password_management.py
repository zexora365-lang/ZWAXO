
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session
from zwaxo.identity.credentials import UserCredential
from zwaxo.identity.passwords import hash_password, verify_password
from zwaxo.identity.session import UserSession


class IncorrectCurrentPasswordError(Exception):
    """Raised when the supplied current password is incorrect."""


class PasswordReuseError(Exception):
    """Raised when the new password matches the current password."""


def change_password(
    db: Session,
    user_id: UUID,
    current_session: UserSession,
    current_password: str,
    new_password: str,
) -> int:
    """
    Change a user's password and revoke all other sessions atomically.

    The session used for this request remains active.

    Returns:
        Number of other sessions revoked.
    """

    try:
        credential = db.scalar(
            select(UserCredential)
            .where(UserCredential.user_id == user_id)
            .with_for_update()
        )

        if credential is None:
            raise RuntimeError(
                "Authenticated user has no password credential."
            )

        if not verify_password(
            current_password,
            credential.password_hash,
        ):
            raise IncorrectCurrentPasswordError

        if verify_password(
            new_password,
            credential.password_hash,
        ):
            raise PasswordReuseError

        now = datetime.now(UTC)

        credential.password_hash = hash_password(new_password)
        credential.password_changed_at = now

        result = db.execute(
            update(UserSession)
            .where(
                UserSession.user_id == user_id,
                UserSession.id != current_session.id,
                UserSession.revoked_at.is_(None),
            )
            .values(revoked_at=now)
            .execution_options(synchronize_session=False)
        )

        revoked_count = result.rowcount or 0

        db.commit()

        return revoked_count

    except Exception:
        db.rollback()
        raise
