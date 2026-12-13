
from zwaxo.identity.tokens import (
    generate_access_token,
    hash_access_token,
)


def test_access_token_is_generated() -> None:
    token = generate_access_token()

    assert isinstance(token, str)
    assert len(token) >= 40


def test_access_tokens_are_unique() -> None:
    first_token = generate_access_token()
    second_token = generate_access_token()

    assert first_token != second_token


def test_token_hash_is_deterministic() -> None:
    token = generate_access_token()

    assert hash_access_token(token) == hash_access_token(token)


def test_token_hash_does_not_equal_raw_token() -> None:
    token = generate_access_token()

    assert hash_access_token(token) != token


def test_token_hash_is_sha256_hexadecimal() -> None:
    token_hash = hash_access_token(generate_access_token())

    assert len(token_hash) == 64
    assert all(character in "0123456789abcdef" for character in token_hash)
