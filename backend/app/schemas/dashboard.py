"""Pydantic schemas for live database-aggregated dashboard telemetry (/api/dashboard)."""

from datetime import datetime
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field

TimeRangeLiteral = Literal["24h", "7d", "30d"]


class TopAgentMetric(BaseModel):
    """Per-agent query and risk counts aggregated from persisted QueryRequest rows."""

    agent_id: int
    agent_name: str
    is_active: bool
    total_queries: int
    allowed_count: int
    blocked_count: int
    approval_required_count: int
    high_or_critical_count: int


class DashboardStatsResponse(BaseModel):
    """Real database aggregate metrics returned by GET /api/dashboard/stats."""

    time_range: TimeRangeLiteral
    window_start: datetime
    window_end: datetime
    total_queries: int
    allowed_queries: int
    blocked_queries: int
    approval_required_queries: int
    executed_queries: int
    high_risk_queries: int
    critical_risk_queries: int
    high_or_critical_risk_queries: int
    pending_approvals: int
    total_agents: int
    active_agents: int
    total_databases: int
    active_databases: int
    total_policies: int
    active_policies: int
    sandbox_simulations: int
    decisions: Dict[str, int] = Field(default_factory=dict)
    risk_breakdown: Dict[str, int] = Field(default_factory=dict)
    top_agents: List[TopAgentMetric] = Field(default_factory=list)


class ActivityBucket(BaseModel):
    """Hourly (24h) or daily (7d / 30d) query volume and decision bucket."""

    bucket_start: datetime
    label: str
    total: int
    allowed: int
    blocked: int
    require_approval: int
    high_or_critical: int


class RecentActivityItem(BaseModel):
    """Recent evaluated QueryRequest summary for dashboard activity feed."""

    id: int
    agent_id: int
    agent_name: Optional[str] = None
    database_connection_id: int
    database_name: Optional[str] = None
    operation_type: str
    tables_accessed: List[str] = Field(default_factory=list)
    decision: str
    risk_score: int
    risk_category: str
    execution_status: str
    created_at: datetime


class DashboardActivityResponse(BaseModel):
    """Time-series buckets, top agents, and recent evaluated queries for GET /api/dashboard/activity."""

    time_range: TimeRangeLiteral
    window_start: datetime
    window_end: datetime
    buckets: List[ActivityBucket] = Field(default_factory=list)
    top_agents: List[TopAgentMetric] = Field(default_factory=list)
    recent_queries: List[RecentActivityItem] = Field(default_factory=list)


class SecurityEventItem(BaseModel):
    """High-signal security or blocked/high-risk AuditLog record (never includes secrets)."""

    id: int
    event_type: str
    actor_type: str
    agent_id: Optional[int] = None
    agent_name: Optional[str] = None
    query_request_id: Optional[int] = None
    decision: Optional[str] = None
    risk_score: Optional[int] = None
    risk_category: Optional[str] = None
    reason: Optional[str] = None
    created_at: datetime


class DashboardSecurityEventsResponse(BaseModel):
    """Real security events returned by GET /api/dashboard/security-events."""

    time_range: TimeRangeLiteral
    window_start: datetime
    window_end: datetime
    total: int
    blocked_count: int
    high_or_critical_count: int
    items: List[SecurityEventItem] = Field(default_factory=list)
