"""Pydantic schemas for AgentVaultX API requests and responses."""

from datetime import datetime
from pydantic import BaseModel, Field

from app.schemas.auth import (
    LoginRequest,
    LogoutResponse,
    TokenResponse,
    UserResponse,
)
from app.schemas.policy import (
    PolicyCreate,
    PolicyListResponse,
    PolicyResponse,
    PolicyUpdate,
)


class HealthResponse(BaseModel):
    """Health check response schema."""

    status: str = Field(..., examples=["healthy"])
    service: str = Field(..., examples=["AgentVaultX"])
    environment: str = Field(..., examples=["development"])
    database: str = Field(..., examples=["connected"])
    timestamp: datetime


__all__ = [
    "HealthResponse",
    "LoginRequest",
    "LogoutResponse",
    "PolicyCreate",
    "PolicyListResponse",
    "PolicyResponse",
    "PolicyUpdate",
    "TokenResponse",
    "UserResponse",
]
