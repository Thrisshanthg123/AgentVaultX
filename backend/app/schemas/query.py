"""Pydantic schemas for agent query evaluation (/api/queries/evaluate) and admin query monitor (/api/queries)."""

from datetime import datetime
from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, ConfigDict, Field


class TriggeredRiskRuleSchema(BaseModel):
    """Rule-based risk factor triggered during query evaluation."""

    name: str
    points: int
    description: str


class QueryEvaluateRequest(BaseModel):
    """Agent payload submitted to POST /api/queries/evaluate."""

    model_config = ConfigDict(extra="forbid")

    sql: str = Field(..., min_length=1, max_length=100_000)
    params: Optional[Union[List[Any], Dict[str, Any]]] = None
    database_connection_id: Optional[int] = Field(default=None, ge=1)
    max_rows: Optional[int] = Field(default=None, ge=1, le=1000)


class QueryEvaluateResponse(BaseModel):
    """Structured evaluation and execution outcome returned by POST /api/queries/evaluate."""

    query_request_id: int
    agent_id: int
    agent_name: str
    database_connection_id: int
    operation_type: str
    tables_accessed: List[str]
    touches_sensitive_table: bool
    decision: str
    triggered_policy_id: Optional[int] = None
    triggered_policy_name: Optional[str] = None
    reason: str
    detail: str
    risk_score: int
    risk_category: str
    risk_rules_triggered: List[TriggeredRiskRuleSchema] = Field(default_factory=list)
    risk_explanation: str
    execution_status: str
    executed: bool
    approval_request_id: Optional[int] = None
    approval_status: Optional[str] = None
    approval_expires_at: Optional[datetime] = None
    columns: List[str] = Field(default_factory=list)
    rows: List[Dict[str, Any]] = Field(default_factory=list)
    rows_affected: Optional[int] = None
    truncated: bool = False
    duration_ms: Optional[float] = None
    error_code: Optional[str] = None
    created_at: datetime
    executed_at: Optional[datetime] = None


class QueryRequestResponse(BaseModel):
    """Admin view of a persisted QueryRequest record (never includes secrets or credentials)."""

    id: int
    agent_id: int
    agent_name: Optional[str] = None
    database_connection_id: int
    database_name: Optional[str] = None
    raw_sql: str
    normalized_sql: Optional[str] = None
    operation_type: str
    tables_accessed: List[str]
    touches_sensitive_table: bool
    parameters: Dict[str, Any] = Field(default_factory=dict)
    decision: str
    triggered_policy_id: Optional[int] = None
    triggered_policy_name: Optional[str] = None
    decision_reason: str
    risk_score: int
    risk_category: str
    risk_rules_triggered: List[str] = Field(default_factory=list)
    risk_explanation: str
    execution_status: str
    approval_request_id: Optional[int] = None
    approval_status: Optional[str] = None
    rows_affected: Optional[int] = None
    result_preview: Optional[Any] = None
    error_message: Optional[str] = None
    created_at: datetime
    executed_at: Optional[datetime] = None


class QueryRequestListResponse(BaseModel):
    """Paginated response for GET /api/queries."""

    items: List[QueryRequestResponse]
    total: int
    skip: int
    limit: int


class AgentQueryStatusResponse(BaseModel):
    """Agent-scoped polling response for GET /api/queries/{id}/status."""

    query_request_id: int
    agent_id: int
    decision: str
    execution_status: str
    executed: bool
    approval_request_id: Optional[int] = None
    approval_status: Optional[str] = None
    approval_expires_at: Optional[datetime] = None
    review_comment: Optional[str] = None
    rows_affected: Optional[int] = None
    rows: List[Dict[str, Any]] = Field(default_factory=list)
    error_message: Optional[str] = None
    created_at: datetime
    executed_at: Optional[datetime] = None
