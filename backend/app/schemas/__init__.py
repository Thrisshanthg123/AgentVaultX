"""Pydantic schemas for AgentVaultX API requests and responses."""

from datetime import datetime
from pydantic import BaseModel, Field

from app.schemas.agent import (
    AgentCreate,
    AgentCreatedResponse,
    AgentListResponse,
    AgentResponse,
    AgentUpdate,
)
from app.schemas.approval import (
    ApprovalActionRequest,
    ApprovalListResponse,
    ApprovalResponse,
)
from app.schemas.audit_log import AuditLogListResponse, AuditLogResponse
from app.schemas.auth import (
    AuthMethodsResponse,
    LoginRequest,
    LogoutResponse,
    TokenResponse,
    UserResponse,
)
from app.schemas.dashboard import (
    ActivityBucket,
    DashboardActivityResponse,
    DashboardSecurityEventsResponse,
    DashboardStatsResponse,
    RecentActivityItem,
    SecurityEventItem,
    TopAgentMetric,
)
from app.schemas.policy import (
    PolicyCreate,
    PolicyListResponse,
    PolicyResponse,
    PolicyUpdate,
)
from app.schemas.query import (
    AgentQueryStatusResponse,
    QueryEvaluateRequest,
    QueryEvaluateResponse,
    QueryRequestListResponse,
    QueryRequestResponse,
    TriggeredRiskRuleSchema,
)
from app.schemas.sandbox import (
    SandboxSessionListResponse,
    SandboxSessionResponse,
    SandboxSimulateRequest,
)


class HealthResponse(BaseModel):
    """Health check response schema."""

    status: str = Field(..., examples=["healthy"])
    service: str = Field(..., examples=["AgentVaultX"])
    environment: str = Field(..., examples=["development"])
    database: str = Field(..., examples=["connected"])
    timestamp: datetime


__all__ = [
    "ActivityBucket",
    "AgentCreate",
    "AgentCreatedResponse",
    "AgentListResponse",
    "AgentQueryStatusResponse",
    "AgentResponse",
    "AgentUpdate",
    "ApprovalActionRequest",
    "ApprovalListResponse",
    "ApprovalResponse",
    "AuditLogListResponse",
    "AuditLogResponse",
    "AuthMethodsResponse",
    "DashboardActivityResponse",
    "DashboardSecurityEventsResponse",
    "DashboardStatsResponse",
    "HealthResponse",
    "LoginRequest",
    "LogoutResponse",
    "PolicyCreate",
    "PolicyListResponse",
    "PolicyResponse",
    "PolicyUpdate",
    "QueryEvaluateRequest",
    "QueryEvaluateResponse",
    "QueryRequestListResponse",
    "QueryRequestResponse",
    "RecentActivityItem",
    "SandboxSessionListResponse",
    "SandboxSessionResponse",
    "SandboxSimulateRequest",
    "SecurityEventItem",
    "TokenResponse",
    "TopAgentMetric",
    "TriggeredRiskRuleSchema",
    "UserResponse",
]
