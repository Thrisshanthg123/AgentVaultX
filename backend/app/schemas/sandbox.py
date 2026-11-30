"""Pydantic schemas for isolated SQLite backup sandbox simulations (/api/sandbox)."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.query import TriggeredRiskRuleSchema


class SandboxSimulateRequest(BaseModel):
    """Admin request payload for POST /api/sandbox/simulate."""

    model_config = ConfigDict(extra="forbid")

    sql: str = Field(..., min_length=1, max_length=100_000)
    params: Optional[Union[List[Any], Dict[str, Any]]] = None
    agent_id: Optional[int] = Field(default=None, ge=1)
    database_connection_id: Optional[int] = Field(default=None, ge=1)
    max_rows: Optional[int] = Field(default=None, ge=1, le=1000)
    timeout_seconds: Optional[float] = Field(default=None, gt=0.0, le=60.0)
    enforce_agent_scope: bool = False


class SandboxSessionResponse(BaseModel):
    """Response model for a SandboxSession — always labeled SIMULATED, never EXECUTED."""

    id: int
    agent_id: Optional[int] = None
    agent_name: Optional[str] = None
    database_connection_id: Optional[int] = None
    database_name: Optional[str] = None
    created_by_user_id: Optional[int] = None
    raw_sql: str
    normalized_sql: Optional[str] = None
    operation_type: str
    tables_accessed: List[str] = Field(default_factory=list)
    policy_decision: str
    triggered_policy_id: Optional[int] = None
    triggered_policy_name: Optional[str] = None
    policy_reason: Optional[str] = None
    risk_score: int
    risk_category: str
    risk_rules_triggered: List[TriggeredRiskRuleSchema] = Field(default_factory=list)
    risk_explanation: Optional[str] = None
    execution_mode_label: Literal["SIMULATED"] = "SIMULATED"
    execution_status: Literal["SIMULATED"] = "SIMULATED"
    executed: Literal[False] = False
    status: str
    rolled_back: bool = True
    rows_affected: int = 0
    before_state: Dict[str, Any] = Field(default_factory=dict)
    after_state: Dict[str, Any] = Field(default_factory=dict)
    columns: List[str] = Field(default_factory=list)
    query_output: List[Any] = Field(default_factory=list)
    truncated: bool = False
    duration_ms: float = 0.0
    error_message: Optional[str] = None
    created_at: datetime


class SandboxSessionListResponse(BaseModel):
    """Paginated response for GET /api/sandbox/sessions."""

    items: List[SandboxSessionResponse]
    total: int
    skip: int
    limit: int
