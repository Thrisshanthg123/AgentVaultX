"""Fernet symmetric encryption for stored target database connection URLs.

Credentials and connection strings are encrypted before database persistence and
never exposed in API responses or audit logs.
"""

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from app.config import get_settings


class EncryptionError(Exception):
    """Raised when encrypting or decrypting stored connection details fails."""


def _build_fernet(raw_key: str) -> Fernet:
    cleaned = (raw_key or "").strip()
    if not cleaned:
        raise EncryptionError("ENCRYPTION_KEY environment variable is empty.")

    key_bytes = cleaned.encode("utf-8")
    # Accept a native 32-byte urlsafe-base64 Fernet key (44 chars) directly;
    # otherwise derive a deterministic 32-byte urlsafe-base64 key via SHA-256.
    try:
        if len(key_bytes) == 44:
            decoded = base64.urlsafe_b64decode(key_bytes)
            if len(decoded) == 32:
                return Fernet(key_bytes)
    except Exception:
        pass

    derived = base64.urlsafe_b64encode(hashlib.sha256(key_bytes).digest())
    return Fernet(derived)


def encrypt_connection_url(connection_url: str) -> str:
    """Encrypt a plaintext database connection URL using ENCRYPTION_KEY."""
    if not connection_url or not connection_url.strip():
        raise EncryptionError("Database connection URL must not be empty.")
    settings = get_settings()
    fernet = _build_fernet(settings.ENCRYPTION_KEY)
    token = fernet.encrypt(connection_url.strip().encode("utf-8"))
    return token.decode("ascii")


def decrypt_connection_url(encrypted_connection_url: str) -> str:
    """Decrypt an encrypted database connection URL for internal controlled execution."""
    if not encrypted_connection_url or not encrypted_connection_url.strip():
        raise EncryptionError("Encrypted connection URL is empty.")
    settings = get_settings()
    fernet = _build_fernet(settings.ENCRYPTION_KEY)
    try:
        plaintext = fernet.decrypt(encrypted_connection_url.strip().encode("ascii"))
    except InvalidToken as exc:
        raise EncryptionError(
            "Unable to decrypt database connection details with current ENCRYPTION_KEY."
        ) from exc
    return plaintext.decode("utf-8")
