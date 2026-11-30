"""Pydantic schemas for the human-in-the-loop approval workflow (/api/approvals)."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class ApprovalActionRequest(BaseModel):
    """Optional note and SQL confirmation payload for approve/reject endpoints."""

    model_config = ConfigDict(extra="forbid")

    note: Optional[str] = Field(default=None, max_length=1024)
    comment: Optional[str] = Field(default=None, max_length=1024)
    expected_sql: Optional[str] = Field(default=None, max_length=100_000)

    def resolved_note(self) -> Optional[str]:
        raw = self.note if self.note is not None else self.comment
        if raw is None:
            return None
        cleaned = raw.strip()
        return cleaned if cleaned else None


class ApprovalResponse(BaseModel):
    """Admin view of an ApprovalRequest including bound query SQL, risk, and expiry."""

    id: int
    query_request_id: int
    agent_id: int
    agent_name: Optional[str] = None
    database_connection_id: int
    database_name: Optional[str] = None
    triggered_policy_id: Optional[int] = None
    triggered_policy_name: Optional[str] = None
    status: str
    raw_sql: Optional[str] = None
    normalized_sql: Optional[str] = None
    operation_type: Optional[str] = None
    tables_accessed: List[str] = Field(default_factory=list)
    parameters: Dict[str, Any] = Field(default_factory=dict)
    sql_params_hash: Optional[str] = None
    risk_score: int
    risk_category: str
    risk_rules_triggered: List[str] = Field(default_factory=list)
    reason: str
    reviewed_by_user_id: Optional[int] = None
    reviewed_by_username: Optional[str] = None
    review_comment: Optional[str] = None
    execution_status: Optional[str] = None
    execution_result: Optional[Any] = None
    created_at: datetime
    expires_at: Optional[datetime] = None
    reviewed_at: Optional[datetime] = None
    executed_at: Optional[datetime] = None


class ApprovalListResponse(BaseModel):
    """Paginated response for GET /api/approvals."""

    items: List[ApprovalResponse]
    total: int
    skip: int
    limit: int
