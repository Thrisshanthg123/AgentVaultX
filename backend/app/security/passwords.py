"""Argon2id password hashing and timing-safe verification utilities."""

import secrets
from typing import Optional

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_ADMIN_PASSWORD_LENGTH = 12

_password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=2,
)

# Ephemeral random dummy hash generated at process startup so unknown-user
# login verification executes identical Argon2 work without any hardcoded secret.
_DUMMY_ARGON2_HASH = _password_hasher.hash(secrets.token_urlsafe(32))


def validate_password_strength(password: str) -> None:
    """Validate minimum password length requirement."""
    if not password or len(password) < MIN_ADMIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must be at least {MIN_ADMIN_PASSWORD_LENGTH} characters long."
        )


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    validate_password_strength(password)
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2 hash."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def verify_password_constant_time(
    password: str, password_hash: Optional[str]
) -> bool:
    """Verify password with constant-time dummy fallback when user does not exist."""
    if not password_hash:
        verify_password(password, _DUMMY_ARGON2_HASH)
        return False
    return verify_password(password, password_hash)
