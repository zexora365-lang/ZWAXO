
import uuid
from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Index,
    String,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column
from zwaxo.database.session import Base


class GoogleNativeLoginAttempt(Base):
    __tablename__ = "google_native_login_attempts"

    __table_args__ = (
        CheckConstraint(
            "length(state_hash) = 64",
            name="ck_google_native_login_attempts_state_hash_length",
        ),
        CheckConstraint(
            "length(nonce_hash) = 64",
            name="ck_google_native_login_attempts_nonce_hash_length",
        ),
        Index(
            "ix_google_native_login_attempts_expires_at",
            "expires_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    state_hash: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        nullable=False,
    )

    nonce_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
