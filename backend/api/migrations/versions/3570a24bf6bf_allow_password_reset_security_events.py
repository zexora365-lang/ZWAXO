
"""allow password reset security events

Revision ID: 3570a24bf6bf
Revises: e975fd450784
Create Date: 2026-12-16 22:16:54.520730

"""

from typing import Sequence, Union

from alembic import op


revision: str = "3570a24bf6bf"
down_revision: Union[str, Sequence[str], None] = "e975fd450784"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Allow password_reset security events."""

    op.drop_constraint(
        "ck_user_security_events_event_type",
        "user_security_events",
        type_="check",
    )

    op.create_check_constraint(
        "ck_user_security_events_event_type",
        "user_security_events",
        "event_type IN ("
        "'login_succeeded', "
        "'login_failed', "
        "'logout', "
        "'session_revoked', "
        "'password_changed', "
        "'password_reset'"
        ")",
    )


def downgrade() -> None:
    """Restore the original security-event constraint."""

    op.drop_constraint(
        "ck_user_security_events_event_type",
        "user_security_events",
        type_="check",
    )

    op.create_check_constraint(
        "ck_user_security_events_event_type",
        "user_security_events",
        "event_type IN ("
        "'login_succeeded', "
        "'login_failed', "
        "'logout', "
        "'session_revoked', "
        "'password_changed'"
        ")",
    )
