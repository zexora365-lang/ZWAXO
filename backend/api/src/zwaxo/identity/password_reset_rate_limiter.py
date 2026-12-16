
import hashlib
import hmac
import ipaddress
import math
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import case, or_, select
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session
from zwaxo.core.config import get_settings
from zwaxo.identity.password_reset_rate_limit import (
    PasswordResetRateLimitBucket,
)

REQUEST_WINDOW = timedelta(hours=1)
CONFIRM_WINDOW = timedelta(minutes=15)

REQUEST_EMAIL_LIMIT = 3
REQUEST_IP_LIMIT = 10
CONFIRM_IP_LIMIT = 10


class PasswordResetRateLimitExceeded(Exception):
    """Raised when a password-recovery operation exceeds its rate limit."""

    def __init__(self, retry_after: int) -> None:
        self.retry_after = max(1, retry_after)
        super().__init__("Password recovery temporarily rate limited.")


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _normalize_email(email: str) -> str:
    return email.strip().lower()


def _normalize_ip_address(ip_address: str) -> str:
    try:
        return str(ipaddress.ip_address(ip_address.strip()))
    except ValueError:
        return ip_address.strip().casefold()


def _key_hash(scope: str, value: str) -> str:
    settings = get_settings()
    secret = settings.password_reset_rate_limit_hmac_secret

    if secret is None:
        raise RuntimeError(
            "Password-reset rate-limit HMAC secret is not configured."
        )

    message = f"{scope}:{value}".encode()
    key = secret.get_secret_value().encode("utf-8")

    return hmac.new(
        key,
        message,
        hashlib.sha256,
    ).hexdigest()


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)

    return value.astimezone(UTC)


def _build_insert(db: Session):
    dialect = db.get_bind().dialect.name

    if dialect == "postgresql":
        return postgresql_insert(PasswordResetRateLimitBucket)

    if dialect == "sqlite":
        return sqlite_insert(PasswordResetRateLimitBucket)

    raise RuntimeError(
        "Unsupported database dialect for password-reset rate limiting: "
        f"{dialect}"
    )


def _window_duration(scope: str) -> timedelta:
    if scope in {"request_email", "request_ip"}:
        return REQUEST_WINDOW

    if scope == "confirm_ip":
        return CONFIRM_WINDOW

    raise RuntimeError("Unknown password-reset rate-limit scope.")


def _get_retry_after(
    db: Session,
    *,
    keys: list[tuple[str, str]],
    now: datetime,
) -> int:
    model = PasswordResetRateLimitBucket

    filters = [
        (model.scope == scope) & (model.key_hash == key_hash)
        for scope, key_hash in keys
    ]

    if not filters:
        return 0

    blocked_buckets = db.scalars(
        select(model).where(
            or_(*filters),
            model.blocked_until > now,
        )
    ).all()

    retry_after = 0

    for bucket in blocked_buckets:
        duration = _window_duration(bucket.scope)
        window_end = (
            _as_utc(bucket.window_started_at) + duration
        )
        effective_end = min(
            _as_utc(bucket.blocked_until),
            window_end,
        )

        remaining = (
            effective_end - now
        ).total_seconds()

        retry_after = max(
            retry_after,
            math.ceil(remaining),
        )

    return max(0, retry_after)


def _check_buckets(
    db: Session,
    *,
    keys: list[tuple[str, str]],
    now: datetime,
) -> None:
    retry_after = _get_retry_after(
        db,
        keys=keys,
        now=now,
    )

    if retry_after > 0:
        raise PasswordResetRateLimitExceeded(retry_after)


def _record_bucket_attempt(
    db: Session,
    *,
    scope: str,
    key_hash: str,
    attempt_limit: int,
    window_duration: timedelta,
    now: datetime,
) -> None:
    model = PasswordResetRateLimitBucket

    expired_window = (
        model.window_started_at <= now - window_duration
    )

    effective_attempts = case(
        (expired_window, 1),
        else_=model.attempts + 1,
    )

    block_until = case(
        (
            effective_attempts >= attempt_limit,
            now + window_duration,
        ),
        else_=None,
    )

    statement = _build_insert(db).values(
        id=uuid.uuid4(),
        scope=scope,
        key_hash=key_hash,
        attempts=1,
        window_started_at=now,
        blocked_until=(
            now + window_duration
            if attempt_limit <= 1
            else None
        ),
        created_at=now,
        updated_at=now,
    )

    statement = statement.on_conflict_do_update(
        index_elements=[
            model.scope,
            model.key_hash,
        ],
        set_={
            "attempts": effective_attempts,
            "window_started_at": case(
                (expired_window, now),
                else_=model.window_started_at,
            ),
            "blocked_until": case(
                (expired_window, None),
                else_=block_until,
            ),
            "updated_at": now,
        },
    )

    db.execute(statement)


def _request_keys(
    *,
    email: str,
    ip_address: str,
) -> list[tuple[str, str]]:
    return [
        (
            "request_email",
            _key_hash(
                "request_email",
                _normalize_email(email),
            ),
        ),
        (
            "request_ip",
            _key_hash(
                "request_ip",
                _normalize_ip_address(ip_address),
            ),
        ),
    ]


def _confirmation_keys(
    *,
    ip_address: str,
) -> list[tuple[str, str]]:
    return [
        (
            "confirm_ip",
            _key_hash(
                "confirm_ip",
                _normalize_ip_address(ip_address),
            ),
        ),
    ]


def _consume_attempt(
    db: Session,
    *,
    keys: list[tuple[str, str]],
    limits: dict[str, int],
    window_duration: timedelta,
    now: datetime,
) -> int:
    """Record attempts and return the retry duration if blocked.

    The caller must commit the transaction before returning HTTP 429.
    """

    for scope, key_hash in keys:
        _record_bucket_attempt(
            db,
            scope=scope,
            key_hash=key_hash,
            attempt_limit=limits[scope],
            window_duration=window_duration,
            now=now,
        )

    return _get_retry_after(
        db,
        keys=keys,
        now=now,
    )


def consume_password_reset_request_attempt(
    db: Session,
    *,
    email: str,
    ip_address: str,
    now: datetime | None = None,
) -> int:
    """Atomically record a request and return its retry duration."""

    current_time = now or _utc_now()

    return _consume_attempt(
        db,
        keys=_request_keys(
            email=email,
            ip_address=ip_address,
        ),
        limits={
            "request_email": REQUEST_EMAIL_LIMIT,
            "request_ip": REQUEST_IP_LIMIT,
        },
        window_duration=REQUEST_WINDOW,
        now=current_time,
    )


def consume_password_reset_confirmation_attempt(
    db: Session,
    *,
    ip_address: str,
    now: datetime | None = None,
) -> int:
    """Atomically record a confirmation attempt."""

    current_time = now or _utc_now()

    return _consume_attempt(
        db,
        keys=_confirmation_keys(ip_address=ip_address),
        limits={
            "confirm_ip": CONFIRM_IP_LIMIT,
        },
        window_duration=CONFIRM_WINDOW,
        now=current_time,
    )


def check_password_reset_request_rate_limit(
    db: Session,
    *,
    email: str,
    ip_address: str,
    now: datetime | None = None,
) -> None:
    """Check email and IP request buckets without recording an attempt."""

    current_time = now or _utc_now()

    _check_buckets(
        db,
        keys=_request_keys(
            email=email,
            ip_address=ip_address,
        ),
        now=current_time,
    )


def record_password_reset_request(
    db: Session,
    *,
    email: str,
    ip_address: str,
    now: datetime | None = None,
) -> None:
    """Record a reset request for both email and IP buckets."""

    current_time = now or _utc_now()

    keys = _request_keys(
        email=email,
        ip_address=ip_address,
    )

    limits = {
        "request_email": REQUEST_EMAIL_LIMIT,
        "request_ip": REQUEST_IP_LIMIT,
    }

    for scope, key_hash in keys:
        _record_bucket_attempt(
            db,
            scope=scope,
            key_hash=key_hash,
            attempt_limit=limits[scope],
            window_duration=REQUEST_WINDOW,
            now=current_time,
        )


def check_password_reset_confirmation_rate_limit(
    db: Session,
    *,
    ip_address: str,
    now: datetime | None = None,
) -> None:
    """Check the IP confirmation-attempt bucket without recording."""

    current_time = now or _utc_now()

    _check_buckets(
        db,
        keys=_confirmation_keys(ip_address=ip_address),
        now=current_time,
    )


def record_password_reset_confirmation_attempt(
    db: Session,
    *,
    ip_address: str,
    now: datetime | None = None,
) -> None:
    """Record a password-reset confirmation attempt."""

    current_time = now or _utc_now()
    scope, key_hash = _confirmation_keys(
        ip_address=ip_address,
    )[0]

    _record_bucket_attempt(
        db,
        scope=scope,
        key_hash=key_hash,
        attempt_limit=CONFIRM_IP_LIMIT,
        window_duration=CONFIRM_WINDOW,
        now=current_time,
    )
