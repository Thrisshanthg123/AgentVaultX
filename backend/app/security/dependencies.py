"""FastAPI security dependencies for JWT authentication and backend role checks."""

from typing import Any, Dict, Optional, Tuple

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.security.jwt import TokenValidationError, decode_access_token, is_token_revoked

bearer_scheme = HTTPBearer(auto_error=False)

UNAUTHORIZED_EXCEPTION = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Invalid or expired authentication token",
    headers={"WWW-Authenticate": "Bearer"},
)


def get_current_user_and_claims(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> Tuple[User, Dict[str, Any]]:
    """Validate Bearer JWT, check revocation table, and return (User, claims)."""
    if (
        credentials is None
        or not credentials.scheme
        or credentials.scheme.lower() != "bearer"
        or not credentials.credentials
    ):
        raise UNAUTHORIZED_EXCEPTION

    try:
        claims = decode_access_token(credentials.credentials)
    except TokenValidationError as exc:
        raise UNAUTHORIZED_EXCEPTION from exc

    jti = claims["jti"]
    if is_token_revoked(db, jti):
        raise UNAUTHORIZED_EXCEPTION

    user_id = int(claims["sub"])
    user = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
    if user is None or not user.is_active:
        raise UNAUTHORIZED_EXCEPTION

    claim_tv = int(claims.get("tv", 1))
    if claim_tv != (user.token_version or 1):
        raise UNAUTHORIZED_EXCEPTION

    return user, claims


def get_current_user(
    user_and_claims: Tuple[User, Dict[str, Any]] = Depends(get_current_user_and_claims),
) -> User:
    """Return the authenticated active User."""
    user, _ = user_and_claims
    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    """Enforce admin role check in the backend on protected routes."""
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required",
        )
    return current_user
