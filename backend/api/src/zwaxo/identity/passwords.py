
from pwdlib import PasswordHash, exceptions

_password_hash = PasswordHash.recommended()


def hash_password(password: str) -> str:
    """Create a secure password hash using the recommended algorithm."""
    return _password_hash.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password without exposing hash-format errors."""
    try:
        return _password_hash.verify(password, password_hash)
    except (
        exceptions.HashVerificationError,
        exceptions.UnknownHashError,
    ):
        return False


def verify_password_and_update(
    password: str,
    password_hash: str,
) -> tuple[bool, str | None]:
    """
    Verify a password and generate an upgraded hash when necessary.

    Returns:
        (True, updated_hash) when verification succeeds and an upgrade
        is needed.
        (True, None) when verification succeeds and no upgrade is needed.
        (False, None) when verification fails.
    """
    try:
        return _password_hash.verify_and_update(
            password,
            password_hash,
        )
    except (
        exceptions.HashVerificationError,
        exceptions.UnknownHashError,
    ):
        return False, None
