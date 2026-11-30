"""Query evaluation gateway (agent API key) and admin query monitor routes (/api/queries)."""

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.models import Agent, AuditLog, QueryRequest, User
from app.schemas.query import (
    AgentQueryStatusResponse,
    QueryEvaluateRequest,
    QueryEvaluateResponse,
    QueryRequestListResponse,
    QueryRequestResponse,
)
from app.security.dependencies import get_current_agent, require_admin
from app.security.policy_engine import DECISION_BLOCK, VALID_POLICY_EFFECTS
from app.security.rate_limit import get_default_rate_limit, limiter
from app.security.risk_engine import VALID_RISK_CATEGORIES
from app.services.approval_service import expire_stale_approvals, resolve_approval_expiry
from app.services.query_pipeline import evaluate_and_process_agent_query

router = APIRouter(prefix="/api/queries", tags=["Queries"])


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _normalize_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _serialize_query_request(
    row: QueryRequest,
    *,
    include_preview: bool = False,
) -> QueryRequestResponse:
    return QueryRequestResponse(
        id=row.id,
        agent_id=row.agent_id,
        agent_name=row.agent.name if row.agent is not None else None,
        database_connection_id=row.database_connection_id,
        database_name=(
            row.database_connection.name if row.database_connection is not None else None
        ),
        raw_sql=row.raw_sql,
        normalized_sql=row.normalized_sql,
        operation_type=row.operation_type,
        tables_accessed=list(row.tables_accessed or []),
        touches_sensitive_table=bool(row.touches_sensitive_table),
        parameters=dict(row.parameters or {}),
        decision=row.decision,
        triggered_policy_id=row.triggered_policy_id,
        triggered_policy_name=(
            row.triggered_policy.name if row.triggered_policy is not None else None
        ),
        decision_reason=row.decision_reason,
        risk_score=row.risk_score,
        risk_category=row.risk_category,
        risk_rules_triggered=list(row.risk_rules_triggered or []),
        risk_explanation=row.risk_explanation,
        execution_status=row.execution_status,
        approval_request_id=(
            row.approval_request.id if row.approval_request is not None else None
        ),
        approval_status=(
            row.approval_request.status if row.approval_request is not None else None
        ),
        rows_affected=row.rows_affected,
        result_preview=row.result_preview if include_preview else None,
        error_message=row.error_message,
        created_at=row.created_at,
        executed_at=row.executed_at,
    )


@router.post("/evaluate", response_model=QueryEvaluateResponse)
@limiter.limit(get_default_rate_limit)
def evaluate_query(
    request: Request,
    response: Response,
    payload: QueryEvaluateRequest,
    agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
) -> QueryEvaluateResponse:
    """Authenticate agent API key, validate/evaluate SQL, record audit log, and execute if ALLOW."""
    http_status, result = evaluate_and_process_agent_query(
        db,
        agent=agent,
        payload=payload,
        ip_address=_client_ip(request),
    )
    response.status_code = http_status
    return result


@router.get("", response_model=QueryRequestListResponse)
def list_queries(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    agent_id: Optional[int] = Query(default=None, ge=1),
    agent: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    risk: Optional[str] = Query(default=None),
    risk_category: Optional[str] = Query(default=None),
    execution_status: Optional[str] = Query(default=None),
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> QueryRequestListResponse:
    """Admin paginated list of evaluated queries with agent, decision, risk, and date-range filters."""
    expire_stale_approvals(db)
    filters = []

    if agent_id is not None:
        filters.append(QueryRequest.agent_id == agent_id)
    if agent is not None and agent.strip():
        cleaned_agent = agent.strip()
        if cleaned_agent.isdigit():
            filters.append(QueryRequest.agent_id == int(cleaned_agent))
        else:
            matched_ids = (
                db.execute(select(Agent.id).where(Agent.name == cleaned_agent))
                .scalars()
                .all()
            )
            if not matched_ids:
                return QueryRequestListResponse(items=[], total=0, skip=skip, limit=limit)
            filters.append(QueryRequest.agent_id.in_(matched_ids))

    if decision is not None:
        norm_decision = decision.strip().upper()
        if norm_decision not in VALID_POLICY_EFFECTS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid decision filter. Allowed: ALLOW, BLOCK, REQUIRE_APPROVAL.",
            )
        filters.append(QueryRequest.decision == norm_decision)

    resolved_risk = risk if risk is not None else risk_category
    if resolved_risk is not None:
        norm_risk = resolved_risk.strip().upper()
        if norm_risk not in VALID_RISK_CATEGORIES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid risk filter. Allowed: LOW, MEDIUM, HIGH, CRITICAL.",
            )
        filters.append(QueryRequest.risk_category == norm_risk)

    if execution_status is not None and execution_status.strip():
        filters.append(QueryRequest.execution_status == execution_status.strip().upper())

    norm_start = _normalize_utc(start_date)
    norm_end = _normalize_utc(end_date)
    if norm_start and norm_end and norm_start > norm_end:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="start_date must be earlier than or equal to end_date.",
        )
    if norm_start is not None:
        filters.append(QueryRequest.created_at >= norm_start)
    if norm_end is not None:
        filters.append(QueryRequest.created_at <= norm_end)

    count_stmt = select(func.count(QueryRequest.id))
    query_stmt = select(QueryRequest).options(
        selectinload(QueryRequest.agent),
        selectinload(QueryRequest.database_connection),
        selectinload(QueryRequest.triggered_policy),
        selectinload(QueryRequest.approval_request),
    )
    for clause in filters:
        count_stmt = count_stmt.where(clause)
        query_stmt = query_stmt.where(clause)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            query_stmt.order_by(QueryRequest.created_at.desc(), QueryRequest.id.desc())
            .offset(skip)
            .limit(limit)
        )
        .scalars()
        .all()
    )

    return QueryRequestListResponse(
        items=[_serialize_query_request(row, include_preview=False) for row in rows],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.get("/{query_id}/status", response_model=AgentQueryStatusResponse)
@limiter.limit(get_default_rate_limit)
def get_agent_query_status(
    query_id: int,
    request: Request,
    agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
) -> AgentQueryStatusResponse:
    """Allow an authenticated agent to poll the status of its OWN query request only."""
    expire_stale_approvals(db)

    row = (
        db.execute(
            select(QueryRequest)
            .options(selectinload(QueryRequest.approval_request))
            .where(QueryRequest.id == query_id)
        )
        .scalars()
        .one_or_none()
    )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Query request not found.",
        )

    if row.agent_id != agent.id:
        db.add(
            AuditLog(
                event_type="CROSS_AGENT_STATUS_DENIED",
                actor_type="agent",
                agent_id=agent.id,
                database_connection_id=row.database_connection_id,
                query_request_id=row.id,
                decision=DECISION_BLOCK,
                reason="Agent attempted to poll another agent's query request.",
                details={
                    "polling_agent_id": agent.id,
                    "owner_agent_id": row.agent_id,
                },
                ip_address=_client_ip(request),
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Agents may only poll their own query requests.",
        )

    approval = row.approval_request
    executed = row.execution_status == "EXECUTED"
    preview_rows = (
        row.result_preview
        if executed and isinstance(row.result_preview, list)
        else []
    )

    return AgentQueryStatusResponse(
        query_request_id=row.id,
        agent_id=row.agent_id,
        decision=row.decision,
        execution_status=row.execution_status,
        executed=executed,
        approval_request_id=approval.id if approval is not None else None,
        approval_status=approval.status if approval is not None else None,
        approval_expires_at=(
            resolve_approval_expiry(approval) if approval is not None else None
        ),
        review_comment=approval.review_comment if approval is not None else None,
        rows_affected=row.rows_affected,
        rows=preview_rows,
        error_message=row.error_message,
        created_at=row.created_at,
        executed_at=row.executed_at,
    )


@router.get("/{query_id}", response_model=QueryRequestResponse)
def get_query(
    query_id: int,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> QueryRequestResponse:
    """Admin detail view of a single QueryRequest record."""
    expire_stale_approvals(db)
    row = (
        db.execute(
            select(QueryRequest)
            .options(
                selectinload(QueryRequest.agent),
                selectinload(QueryRequest.database_connection),
                selectinload(QueryRequest.triggered_policy),
                selectinload(QueryRequest.approval_request),
            )
            .where(QueryRequest.id == query_id)
        )
        .scalars()
        .one_or_none()
    )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Query request not found.",
        )
    return _serialize_query_request(row, include_preview=True)
