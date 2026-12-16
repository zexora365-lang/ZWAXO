
import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column
from zwaxo.database.session import Base


class PasswordResetRateLimitBucket(Base):
    """Stores privacy-preserving password-recovery rate-limit counters."""

    __tablename__ = "password_reset_rate_limit_buckets"

    __table_args__ = (
        UniqueConstraint(
            "scope",
            "key_hash",
            name="uq_password_reset_rate_limit_scope_key",
        ),
        CheckConstraint(
            "scope IN ('request_email', 'request_ip', 'confirm_ip')",
            name="ck_password_reset_rate_limit_scope",
        ),
        CheckConstraint(
            "attempts >= 0",
            name="ck_password_reset_rate_limit_attempts",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    scope: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
    )

    key_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    attempts: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    window_started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    blocked_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )
