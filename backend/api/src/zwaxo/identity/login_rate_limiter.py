
import hashlib
import hmac
import ipaddress
import math
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import case, delete, or_, select
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session
from zwaxo.core.config import get_settings
from zwaxo.identity.login_rate_limit import LoginRateLimitBucket

WINDOW_DURATION = timedelta(minutes=15)
BLOCK_DURATION = timedelta(minutes=1)

IP_ATTEMPT_LIMIT = 20
ACCOUNT_ATTEMPT_LIMIT = 8


class LoginRateLimitExceeded(Exception):
    """Raised when a login request exceeds an authentication rate limit."""

    def __init__(self, retry_after: int) -> None:
        self.retry_after = max(1, retry_after)
        super().__init__("Login temporarily rate limited.")


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _normalize_identifier(identifier: str) -> str:
    return identifier.strip().lower()


def _normalize_ip_address(ip_address: str) -> str:
    try:
        return str(ipaddress.ip_address(ip_address.strip()))
    except ValueError:
        return ip_address.strip().casefold()


def _key_hash(scope: str, value: str) -> str:
    settings = get_settings()
    secret = settings.login_rate_limit_hmac_secret

    if secret is None:
        raise RuntimeError(
            "Login rate-limit HMAC secret is not configured."
        )

    message = f"{scope}:{value}".encode()
    key = secret.get_secret_value().encode()

    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _rate_limit_keys(
    identifier: str,
    ip_address: str | None,
) -> list[tuple[str, str, int]]:
    keys = [
        (
            "account",
            _key_hash("account", _normalize_identifier(identifier)),
            ACCOUNT_ATTEMPT_LIMIT,
        )
    ]

    if ip_address:
        keys.append(
            (
                "ip",
                _key_hash("ip", _normalize_ip_address(ip_address)),
                IP_ATTEMPT_LIMIT,
            )
        )

    return keys


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)

    return value.astimezone(UTC)


def check_login_rate_limit(
    db: Session,
    *,
    identifier: str,
    ip_address: str | None,
    now: datetime | None = None,
) -> None:
    """Reject requests whose account or IP bucket is currently blocked."""

    current_time = now or _utc_now()
    keys = _rate_limit_keys(identifier, ip_address)

    filters = [
        (LoginRateLimitBucket.scope == scope)
        & (LoginRateLimitBucket.key_hash == key_hash)
        for scope, key_hash, _ in keys
    ]

    blocked_buckets = db.scalars(
        select(LoginRateLimitBucket).where(
            or_(*filters),
            LoginRateLimitBucket.blocked_until > current_time,
        )
    ).all()

    retry_after = 0

    for bucket in blocked_buckets:
        remaining = (
            _as_utc(bucket.blocked_until) - current_time
        ).total_seconds()

        retry_after = max(retry_after, math.ceil(remaining))

    if retry_after > 0:
        raise LoginRateLimitExceeded(retry_after)


def _build_insert(db: Session):
    dialect = db.get_bind().dialect.name

    if dialect == "postgresql":
        return postgresql_insert(LoginRateLimitBucket)

    if dialect == "sqlite":
        return sqlite_insert(LoginRateLimitBucket)

    raise RuntimeError(
        f"Unsupported database dialect for login rate limiting: {dialect}"
    )


def _record_bucket_failure(
    db: Session,
    *,
    scope: str,
    key_hash: str,
    attempt_limit: int,
    now: datetime,
) -> None:
    model = LoginRateLimitBucket

    expired_window = (
        model.window_started_at <= now - WINDOW_DURATION
    )

    effective_attempts = case(
        (expired_window, 1),
        else_=model.attempts + 1,
    )

    blocked_after_failure = case(
        (
            effective_attempts >= attempt_limit,
            now + BLOCK_DURATION,
        ),
        else_=model.blocked_until,
    )

    statement = _build_insert(db).values(
        id=uuid.uuid4(),
        scope=scope,
        key_hash=key_hash,
        attempts=1,
        window_started_at=now,
        blocked_until=(
            now + BLOCK_DURATION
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
                (
                    expired_window,
                    (
                        now + BLOCK_DURATION
                        if attempt_limit <= 1
                        else None
                    ),
                ),
                else_=blocked_after_failure,
            ),
            "updated_at": now,
        },
    )

    db.execute(statement)


def record_login_failure(
    db: Session,
    *,
    identifier: str,
    ip_address: str | None,
    now: datetime | None = None,
) -> None:
    """Atomically increment account and IP failure counters."""

    current_time = now or _utc_now()

    for scope, key_hash, attempt_limit in _rate_limit_keys(
        identifier,
        ip_address,
    ):
        _record_bucket_failure(
            db,
            scope=scope,
            key_hash=key_hash,
            attempt_limit=attempt_limit,
            now=current_time,
        )


def clear_login_rate_limits(
    db: Session,
    *,
    identifier: str,
    ip_address: str | None = None,
) -> None:
    """Clear only the account counter after successful authentication.

    The shared IP counter is deliberately retained so successful
    authentication cannot erase failures from other accounts using
    the same network address.
    """

    account_key_hash = _key_hash(
        "account",
        _normalize_identifier(identifier),
    )

    db.execute(
        delete(LoginRateLimitBucket).where(
            LoginRateLimitBucket.scope == "account",
            LoginRateLimitBucket.key_hash == account_key_hash,
        )
    )
