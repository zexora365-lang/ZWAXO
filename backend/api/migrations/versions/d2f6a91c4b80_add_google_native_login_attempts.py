
"""add Google native login attempts and rate-limit scopes

Revision ID: d2f6a91c4b80
Revises: c8d42e91a7f3
Create Date: 2026-12-20
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "d2f6a91c4b80"
down_revision: str | Sequence[str] | None = "c8d42e91a7f3"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "google_native_login_attempts",
        sa.Column(
            "id",
            sa.Uuid(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "state_hash",
            sa.String(length=64),
            nullable=False,
        ),
        sa.Column(
            "nonce_hash",
            sa.String(length=64),
            nullable=False,
        ),
        sa.Column(
            "expires_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column(
            "consumed_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "length(state_hash) = 64",
            name="ck_google_native_login_attempts_state_hash_length",
        ),
        sa.CheckConstraint(
            "length(nonce_hash) = 64",
            name="ck_google_native_login_attempts_nonce_hash_length",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "state_hash",
            name="uq_google_native_login_attempts_state_hash",
        ),
    )

    op.create_index(
        "ix_google_native_login_attempts_expires_at",
        "google_native_login_attempts",
        ["expires_at"],
        unique=False,
    )

    with op.batch_alter_table("login_rate_limit_buckets") as batch_op:
        batch_op.drop_constraint(
            "ck_login_rate_limit_scope",
            type_="check",
        )

        batch_op.alter_column(
            "scope",
            existing_type=sa.String(length=16),
            type_=sa.String(length=32),
            existing_nullable=False,
        )

        batch_op.create_check_constraint(
            "ck_login_rate_limit_scope",
            (
                "scope IN ("
                "'ip', 'account', "
                "'google_start', 'google_complete', "
                "'google_native_start', 'google_native_complete'"
                ")"
            ),
        )


def downgrade() -> None:
    # Remove native Google counters before restoring the old constraint.
    op.execute(
        sa.text(
            """
            DELETE FROM login_rate_limit_buckets
            WHERE scope IN (
                'google_native_start',
                'google_native_complete'
            )
            """
        )
    )

    with op.batch_alter_table("login_rate_limit_buckets") as batch_op:
        batch_op.drop_constraint(
            "ck_login_rate_limit_scope",
            type_="check",
        )

        batch_op.alter_column(
            "scope",
            existing_type=sa.String(length=32),
            type_=sa.String(length=16),
            existing_nullable=False,
        )

        batch_op.create_check_constraint(
            "ck_login_rate_limit_scope",
            (
                "scope IN ("
                "'ip', 'account', "
                "'google_start', 'google_complete'"
                ")"
            ),
        )

    op.drop_index(
        "ix_google_native_login_attempts_expires_at",
        table_name="google_native_login_attempts",
    )

    op.drop_table("google_native_login_attempts")
