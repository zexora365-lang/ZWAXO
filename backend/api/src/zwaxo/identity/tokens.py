
import hashlib
import secrets


def generate_access_token() -> str:
    """Generate a cryptographically secure opaque access token."""
    return secrets.token_urlsafe(32)


def hash_access_token(token: str) -> str:
    """Return the SHA-256 digest of an access token for database storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_password_reset_token() -> str:
    """Generate a high-entropy password-reset token."""
    return secrets.token_urlsafe(32)


def hash_password_reset_token(token: str) -> str:
    """Return the SHA-256 digest of a password-reset token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
