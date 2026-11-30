"""Pydantic schemas for immutable audit log inspection (/api/audit-logs)."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AuditLogResponse(BaseModel):
    """Admin response for a single immutable AuditLog row (never exposes secrets)."""

    id: int
    event_type: str
    actor_type: str
    agent_id: Optional[int] = None
    agent_name: Optional[str] = None
    user_id: Optional[int] = None
    database_connection_id: Optional[int] = None
    query_request_id: Optional[int] = None
    policy_id: Optional[int] = None
    sql_statement: Optional[str] = None
    decision: Optional[str] = None
    risk_score: Optional[int] = None
    risk_category: Optional[str] = None
    reason: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)
    ip_address: Optional[str] = None
    created_at: datetime


class AuditLogListResponse(BaseModel):
    """Paginated response for GET /api/audit-logs."""

    items: List[AuditLogResponse]
    total: int
    skip: int
    limit: int
