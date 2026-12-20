from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from zwaxo.identity.passwords import (
    hash_password,
    verify_password,
    verify_password_and_update,
)


def test_password_hash_is_not_plaintext() -> None:
    password = "Strong-Password-123!"

    password_hash = hash_password(password)

    assert password_hash != password
    assert password_hash.startswith("$argon2id$")


def test_correct_password_is_verified() -> None:
    password = "Strong-Password-123!"
    password_hash = hash_password(password)

    assert verify_password(password, password_hash) is True


def test_incorrect_password_is_rejected() -> None:
    password_hash = hash_password("Strong-Password-123!")

    assert verify_password("Wrong-Password-123!", password_hash) is False


def test_identical_passwords_receive_different_salts() -> None:
    password = "Strong-Password-123!"

    first_hash = hash_password(password)
    second_hash = hash_password(password)

    assert first_hash != second_hash
    assert verify_password(password, first_hash) is True
    assert verify_password(password, second_hash) is True


def test_current_hash_does_not_need_upgrade() -> None:
    password = "Strong-Password-123!"
    password_hash = hash_password(password)

    verified, updated_hash = verify_password_and_update(
        password,
        password_hash,
    )

    assert verified is True
    assert updated_hash is None


def test_weak_legacy_hash_is_upgraded() -> None:
    password = "Strong-Password-123!"

    legacy_hasher = Argon2Hasher(
        time_cost=1,
        memory_cost=1024,
        parallelism=1,
    )
    legacy_hash = legacy_hasher.hash(password)

    current_hasher = PasswordHash.recommended()

    verified, updated_hash = current_hasher.verify_and_update(
        password,
        legacy_hash,
    )

    assert verified is True
    assert updated_hash is not None
    assert updated_hash != legacy_hash
    assert current_hasher.verify(password, updated_hash) is True


def test_malformed_hash_is_rejected_safely() -> None:
    assert (
        verify_password(
            "Strong-Password-123!",
            "not-a-valid-password-hash",
        )
        is False
    )

    verified, updated_hash = verify_password_and_update(
        "Strong-Password-123!",
        "not-a-valid-password-hash",
    )

    assert verified is False
    assert updated_hash is None
