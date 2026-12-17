
"""add Google login attempt length constraints

Revision ID: b7c4e91d2a63
Revises: a41c8d7e2f90
Create Date: 2026-12-17

"""

from collections.abc import Sequence

from alembic import op

revision: str = "b7c4e91d2a63"
down_revision: str | Sequence[str] | None = "a41c8d7e2f90"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_check_constraint(
        "ck_google_login_attempts_state_hash_length",
        "google_login_attempts",
        "length(state_hash) = 64",
    )
    op.create_check_constraint(
        "ck_google_login_attempts_nonce_hash_length",
        "google_login_attempts",
        "length(nonce_hash) = 64",
    )
    op.create_check_constraint(
        "ck_google_login_attempts_code_challenge_length",
        "google_login_attempts",
        "length(code_challenge) = 43",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_google_login_attempts_code_challenge_length",
        "google_login_attempts",
        type_="check",
    )
    op.drop_constraint(
        "ck_google_login_attempts_nonce_hash_length",
        "google_login_attempts",
        type_="check",
    )
    op.drop_constraint(
        "ck_google_login_attempts_state_hash_length",
        "google_login_attempts",
        type_="check",
    )
