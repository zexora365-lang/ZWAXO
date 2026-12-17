
"""add Google login attempts

Revision ID: a41c8d7e2f90
Revises: 412adf4f7b76
Create Date: 2026-12-17

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "a41c8d7e2f90"
down_revision: str | Sequence[str] | None = "412adf4f7b76"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "google_login_attempts",
        sa.Column(
            "id",
            sa.Uuid(),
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
            "client_id",
            sa.String(length=255),
            nullable=False,
        ),
        sa.Column(
            "redirect_uri",
            sa.String(length=2048),
            nullable=False,
        ),
        sa.Column(
            "code_challenge",
            sa.String(length=128),
            nullable=False,
        ),
        sa.Column(
            "code_challenge_method",
            sa.String(length=8),
            server_default=sa.text("'S256'"),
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
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "code_challenge_method = 'S256'",
            name="ck_google_login_attempts_pkce_s256",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "state_hash",
            name="uq_google_login_attempts_state_hash",
        ),
    )

    op.create_index(
        "ix_google_login_attempts_expires_at",
        "google_login_attempts",
        ["expires_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_google_login_attempts_expires_at",
        table_name="google_login_attempts",
    )
    op.drop_table("google_login_attempts")
