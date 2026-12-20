"""add Google login rate-limit scopes

Revision ID: c8d42e91a7f3
Revises: b7c4e91d2a63
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "c8d42e91a7f3"
down_revision: str | Sequence[str] | None = "b7c4e91d2a63"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("login_rate_limit_buckets") as batch_op:
        batch_op.drop_constraint(
            "ck_login_rate_limit_scope",
            type_="check",
        )
        batch_op.create_check_constraint(
            "ck_login_rate_limit_scope",
            "scope IN ('ip', 'account', 'google_start', 'google_complete')",
        )


def downgrade() -> None:
    # Remove Google-specific counters before restoring the old constraint.
    op.execute(
        sa.text(
            """
            DELETE FROM login_rate_limit_buckets
            WHERE scope IN ('google_start', 'google_complete')
            """
        )
    )

    with op.batch_alter_table("login_rate_limit_buckets") as batch_op:
        batch_op.drop_constraint(
            "ck_login_rate_limit_scope",
            type_="check",
        )
        batch_op.create_check_constraint(
            "ck_login_rate_limit_scope",
            "scope IN ('ip', 'account')",
        )
