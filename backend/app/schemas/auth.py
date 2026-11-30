"""Pydantic request and response schemas for passkey and emergency authentication."""

from datetime import datetime
from typing import Any, Dict, Optional

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    """Emergency recovery credentials payload for POST /api/auth/login (disabled by default)."""

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)
    keep_signed_in: bool = False


class PasskeyRegisterOptionsRequest(BaseModel):
    """Payload requesting WebAuthn registration options using a single-use enrollment code."""

    enrollment_code: str = Field(..., min_length=8, max_length=256)


class PasskeyRegisterVerifyRequest(BaseModel):
    """Payload verifying a WebAuthn attestation response using a single-use enrollment code."""

    enrollment_code: str = Field(..., min_length=8, max_length=256)
    challenge_id: str = Field(..., min_length=8, max_length=128)
    credential: Dict[str, Any]
    label: Optional[str] = Field(default="Primary Passkey", max_length=128)


class PasskeyOptionsResponse(BaseModel):
    """Server-generated single-use WebAuthn options and challenge handle."""

    challenge_id: str
    options: Dict[str, Any]


class PasskeyEnrollResponse(BaseModel):
    """Safe confirmation returned after registering a passkey (never includes public key)."""

    id: int
    label: str
    created_at: datetime
    message: str


class PasskeyLoginVerifyRequest(BaseModel):
    """Payload verifying a WebAuthn authentication assertion."""

    challenge_id: str = Field(..., min_length=8, max_length=128)
    credential: Dict[str, Any]
    keep_signed_in: bool = False


class AuthConfigResponse(BaseModel):
    """Public, non-sensitive sign-in capabilities used by legacy auth config probes."""

    passkey_enabled: bool
    password_login_enabled: bool


class AuthMethodsResponse(BaseModel):
    """Public sign-in methods available to the current client."""

    dev_login: bool
    password: bool


class TokenResponse(BaseModel):
    """JWT access token response returned on successful authentication."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int


class UserResponse(BaseModel):
    """Public administrator profile returned by GET /api/auth/me (no email or password_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: str
    is_active: bool
    last_login_at: Optional[datetime] = None
    created_at: datetime


class LogoutResponse(BaseModel):
    """Response returned by POST /api/auth/logout."""

    message: str
