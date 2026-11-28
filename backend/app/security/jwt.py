"""JWT creation, verification, and database-backed token revocation."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple
import uuid

import jwt
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import MAX_KEEP_SIGNED_IN_DAYS, get_settings
from app.models import RevokedToken


class TokenValidationError(Exception):
    """Raised when a JWT access token is missing, malformed, expired, tampered, or revoked."""


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def create_access_token(
    *,
    user_id: int,
    role: str,
    token_version: int = 1,
    keep_signed_in: bool = False,
    expires_delta: Optional[timedelta] = None,
) -> Tuple[str, str, datetime]:
    """Issue a signed JWT containing jti, sub, role, tv, iat, and exp claims.

    The longer KEEP_SIGNED_IN_DAYS lifetime (capped at 14 days) is applied only when
    `keep_signed_in` is explicitly requested; otherwise the short default applies.
    """
    settings = get_settings()
    now = datetime.now(timezone.utc)
    if expires_delta is not None:
        delta = expires_delta
    elif keep_signed_in:
        delta = timedelta(days=min(settings.KEEP_SIGNED_IN_DAYS, MAX_KEEP_SIGNED_IN_DAYS))
    else:
        delta = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    expires_at = now + delta
    jti = uuid.uuid4().hex

    payload: Dict[str, Any] = {
        "jti": jti,
        "sub": str(user_id),
        "role": role,
        "tv": int(token_version),
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded = jwt.encode(
        payload,
        settings.SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )
    return encoded, jti, expires_at


def decode_access_token(token: str) -> Dict[str, Any]:
    """Verify signature, algorithm, and required claims on a JWT access token."""
    if not token or not isinstance(token, str):
        raise TokenValidationError("Authentication token is missing.")

    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            options={"require": ["jti", "sub", "role", "exp"]},
        )
    except jwt.PyJWTError as exc:
        raise TokenValidationError("Invalid or expired authentication token.") from exc

    jti = payload.get("jti")
    sub = payload.get("sub")
    role = payload.get("role")
    if not isinstance(jti, str) or not jti.strip():
        raise TokenValidationError("Invalid token jti claim.")
    if not isinstance(sub, str) or not sub.isdigit():
        raise TokenValidationError("Invalid token subject claim.")
    if not isinstance(role, str) or not role.strip():
        raise TokenValidationError("Invalid token role claim.")

    return payload


def purge_expired_revoked_tokens(db: Session) -> None:
    """Remove revoked token records whose natural JWT expiry has passed."""
    now = datetime.now(timezone.utc)
    db.execute(delete(RevokedToken).where(RevokedToken.expires_at <= now))


def is_token_revoked(db: Session, jti: str) -> bool:
    """Return True if the given token jti is currently revoked."""
    existing = db.execute(
        select(RevokedToken.id).where(RevokedToken.jti == jti)
    ).scalar_one_or_none()
    return existing is not None


def revoke_token(
    db: Session,
    *,
    jti: str,
    user_id: Optional[int],
    expires_at: datetime,
) -> None:
    """Store a revoked JWT jti until its expiration timestamp."""
    purge_expired_revoked_tokens(db)
    if not is_token_revoked(db, jti):
        db.add(
            RevokedToken(
                jti=jti,
                user_id=user_id,
                expires_at=_ensure_utc(expires_at),
            )
        )
    db.commit()
