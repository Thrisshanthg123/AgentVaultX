"""Admin-protected human-in-the-loop approval routes (/api/approvals)."""

from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.models import Agent, ApprovalRequest, User
from app.schemas.approval import (
    ApprovalActionRequest,
    ApprovalListResponse,
    ApprovalResponse,
)
from app.security.dependencies import require_admin
from app.services.approval_service import (
    VALID_APPROVAL_STATUSES,
    approve_approval_request,
    expire_stale_approvals,
    reject_approval_request,
    resolve_approval_expiry,
)

router = APIRouter(
    prefix="/api/approvals",
    tags=["Approvals"],
    dependencies=[Depends(require_admin)],
)


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def serialize_approval_request(row: ApprovalRequest) -> ApprovalResponse:
    """Serialize an ApprovalRequest and its bound QueryRequest without leaking secrets."""
    qr = row.query_request
    return ApprovalResponse(
        id=row.id,
        query_request_id=row.query_request_id,
        agent_id=row.agent_id,
        agent_name=row.agent.name if row.agent is not None else None,
        database_connection_id=row.database_connection_id,
        database_name=(
            row.database_connection.name if row.database_connection is not None else None
        ),
        triggered_policy_id=row.triggered_policy_id,
        triggered_policy_name=(
            row.triggered_policy.name if row.triggered_policy is not None else None
        ),
        status=row.status,
        raw_sql=qr.raw_sql if qr is not None else None,
        normalized_sql=qr.normalized_sql if qr is not None else None,
        operation_type=qr.operation_type if qr is not None else None,
        tables_accessed=list(qr.tables_accessed or []) if qr is not None else [],
        parameters=dict(qr.parameters or {}) if qr is not None else {},
        sql_params_hash=row.sql_params_hash,
        risk_score=row.risk_score,
        risk_category=row.risk_category,
        risk_rules_triggered=(
            list(qr.risk_rules_triggered or []) if qr is not None else []
        ),
        reason=row.reason,
        reviewed_by_user_id=row.reviewed_by_user_id,
        reviewed_by_username=(
            row.reviewed_by_user.username if row.reviewed_by_user is not None else None
        ),
        review_comment=row.review_comment,
        execution_status=qr.execution_status if qr is not None else None,
        execution_result=row.execution_result,
        created_at=row.created_at,
        expires_at=resolve_approval_expiry(row),
        reviewed_at=row.reviewed_at,
        executed_at=row.executed_at,
    )


@router.get("", response_model=ApprovalListResponse)
def list_approvals(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    agent_id: Optional[int] = Query(default=None, ge=1),
    agent: Optional[str] = Query(default=None),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ApprovalListResponse:
    """List approval requests with automatic expiry refresh, status filter, and pagination."""
    expire_stale_approvals(db)

    filters = []
    if status_filter is not None and status_filter.strip():
        norm_status = status_filter.strip().upper()
        if norm_status not in VALID_APPROVAL_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid status filter. Allowed: PENDING, APPROVED, REJECTED, EXPIRED.",
            )
        filters.append(ApprovalRequest.status == norm_status)

    if agent_id is not None:
        filters.append(ApprovalRequest.agent_id == agent_id)
    if agent is not None and agent.strip():
        cleaned = agent.strip()
        if cleaned.isdigit():
            filters.append(ApprovalRequest.agent_id == int(cleaned))
        else:
            matched_ids = (
                db.execute(select(Agent.id).where(Agent.name == cleaned))
                .scalars()
                .all()
            )
            if not matched_ids:
                return ApprovalListResponse(items=[], total=0, skip=skip, limit=limit)
            filters.append(ApprovalRequest.agent_id.in_(matched_ids))

    count_stmt = select(func.count(ApprovalRequest.id))
    query_stmt = select(ApprovalRequest).options(
        selectinload(ApprovalRequest.query_request),
        selectinload(ApprovalRequest.agent),
        selectinload(ApprovalRequest.database_connection),
        selectinload(ApprovalRequest.triggered_policy),
        selectinload(ApprovalRequest.reviewed_by_user),
    )
    for clause in filters:
        count_stmt = count_stmt.where(clause)
        query_stmt = query_stmt.where(clause)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            query_stmt.order_by(ApprovalRequest.created_at.desc(), ApprovalRequest.id.desc())
            .offset(skip)
            .limit(limit)
        )
        .scalars()
        .all()
    )

    return ApprovalListResponse(
        items=[serialize_approval_request(row) for row in rows],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.get("/{approval_id}", response_model=ApprovalResponse)
def get_approval(
    approval_id: int,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ApprovalResponse:
    """Return details of a single ApprovalRequest after refreshing expiry state."""
    expire_stale_approvals(db, approval_id=approval_id)
    row = (
        db.execute(
            select(ApprovalRequest)
            .options(
                selectinload(ApprovalRequest.query_request),
                selectinload(ApprovalRequest.agent),
                selectinload(ApprovalRequest.database_connection),
                selectinload(ApprovalRequest.triggered_policy),
                selectinload(ApprovalRequest.reviewed_by_user),
            )
            .where(ApprovalRequest.id == approval_id)
        )
        .scalars()
        .one_or_none()
    )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Approval request not found.",
        )
    return serialize_approval_request(row)


@router.post("/{approval_id}/approve", response_model=ApprovalResponse)
def approve_request_endpoint(
    approval_id: int,
    request: Request,
    payload: Optional[ApprovalActionRequest] = Body(default=None),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ApprovalResponse:
    """Approve a pending request, verify SQL+params hash binding, and execute ONCE via db_adapter."""
    updated = approve_approval_request(
        db,
        approval_id=approval_id,
        reviewer=admin,
        note=payload.resolved_note() if payload is not None else None,
        expected_sql=payload.expected_sql if payload is not None else None,
        ip_address=_client_ip(request),
    )
    return serialize_approval_request(updated)


@router.post("/{approval_id}/reject", response_model=ApprovalResponse)
def reject_request_endpoint(
    approval_id: int,
    request: Request,
    payload: Optional[ApprovalActionRequest] = Body(default=None),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> ApprovalResponse:
    """Reject a pending approval request without executing SQL and write an audit row."""
    updated = reject_approval_request(
        db,
        approval_id=approval_id,
        reviewer=admin,
        note=payload.resolved_note() if payload is not None else None,
        expected_sql=payload.expected_sql if payload is not None else None,
        ip_address=_client_ip(request),
    )
    return serialize_approval_request(updated)
