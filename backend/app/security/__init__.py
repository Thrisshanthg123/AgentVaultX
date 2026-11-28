"""Security, password hashing, JWT, rate limiting, and dependency exports."""

from app.security.dependencies import (
    get_current_user,
    get_current_user_and_claims,
    require_admin,
)
from app.security.encryption import (
    EncryptionError,
    decrypt_connection_url,
    encrypt_connection_url,
)
from app.security.jwt import (
    TokenValidationError,
    create_access_token,
    decode_access_token,
    is_token_revoked,
    revoke_token,
)
from app.security.passwords import (
    MIN_ADMIN_PASSWORD_LENGTH,
    hash_password,
    validate_password_strength,
    verify_password,
    verify_password_constant_time,
)
from app.security.sql_validator import (
    ALLOWED_OPERATIONS,
    DEFAULT_ALLOWED_FUNCTION_NAMES,
    DEFAULT_MAX_SQL_LENGTH,
    SQLRejectionReason,
    SQLValidationResult,
    hash_sql,
    validate_sql,
)

__all__ = [
    "ALLOWED_OPERATIONS",
    "DEFAULT_ALLOWED_FUNCTION_NAMES",
    "DEFAULT_MAX_SQL_LENGTH",
    "EncryptionError",
    "MIN_ADMIN_PASSWORD_LENGTH",
    "SQLRejectionReason",
    "SQLValidationResult",
    "TokenValidationError",
    "create_access_token",
    "decode_access_token",
    "decrypt_connection_url",
    "encrypt_connection_url",
    "get_current_user",
    "get_current_user_and_claims",
    "hash_password",
    "hash_sql",
    "is_token_revoked",
    "require_admin",
    "revoke_token",
    "validate_password_strength",
    "validate_sql",
    "verify_password",
    "verify_password_constant_time",
]
