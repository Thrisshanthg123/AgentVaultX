"""Admin-protected immutable audit log routes (/api/audit-logs)."""

from datetime import datetime, timezone
from typing import Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Agent, AuditLog, User
from app.schemas.audit_log import AuditLogListResponse, AuditLogResponse
from app.security.dependencies import require_admin
from app.security.policy_engine import VALID_POLICY_EFFECTS
from app.security.risk_engine import VALID_RISK_CATEGORIES

router = APIRouter(
    prefix="/api/audit-logs",
    tags=["Audit Logs"],
    dependencies=[Depends(require_admin)],
)


def _normalize_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _serialize_audit_row(
    row: AuditLog,
    agent_names_by_id: Dict[int, str],
) -> AuditLogResponse:
    return AuditLogResponse(
        id=row.id,
        event_type=row.event_type,
        actor_type=row.actor_type,
        agent_id=row.agent_id,
        agent_name=(
            agent_names_by_id.get(row.agent_id) if row.agent_id is not None else None
        ),
        user_id=row.user_id,
        database_connection_id=row.database_connection_id,
        query_request_id=row.query_request_id,
        policy_id=row.policy_id,
        sql_statement=row.sql_statement,
        decision=row.decision,
        risk_score=row.risk_score,
        risk_category=row.risk_category,
        reason=row.reason,
        details=dict(row.details or {}),
        ip_address=row.ip_address,
        created_at=row.created_at,
    )


@router.get("", response_model=AuditLogListResponse)
def list_audit_logs(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    agent_id: Optional[int] = Query(default=None, ge=1),
    agent: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    risk: Optional[str] = Query(default=None),
    risk_category: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    actor_type: Optional[str] = Query(default=None),
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AuditLogListResponse:
    """Return paginated immutable audit logs filtered by agent, decision, risk, event_type, and date range."""
    filters = []

    if agent_id is not None:
        filters.append(AuditLog.agent_id == agent_id)
    if agent is not None and agent.strip():
        cleaned_agent = agent.strip()
        if cleaned_agent.isdigit():
            filters.append(AuditLog.agent_id == int(cleaned_agent))
        else:
            matched_ids = (
                db.execute(select(Agent.id).where(Agent.name == cleaned_agent))
                .scalars()
                .all()
            )
            if not matched_ids:
                return AuditLogListResponse(items=[], total=0, skip=skip, limit=limit)
            filters.append(AuditLog.agent_id.in_(matched_ids))

    if decision is not None:
        norm_decision = decision.strip().upper()
        if norm_decision not in VALID_POLICY_EFFECTS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid decision filter. Allowed: ALLOW, BLOCK, REQUIRE_APPROVAL.",
            )
        filters.append(AuditLog.decision == norm_decision)

    resolved_risk = risk if risk is not None else risk_category
    if resolved_risk is not None:
        norm_risk = resolved_risk.strip().upper()
        if norm_risk not in VALID_RISK_CATEGORIES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid risk filter. Allowed: LOW, MEDIUM, HIGH, CRITICAL.",
            )
        filters.append(AuditLog.risk_category == norm_risk)

    if event_type is not None and event_type.strip():
        filters.append(AuditLog.event_type == event_type.strip().upper())

    if actor_type is not None and actor_type.strip():
        norm_actor = actor_type.strip().lower()
        if norm_actor not in ("agent", "admin", "system"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid actor_type filter. Allowed: agent, admin, system.",
            )
        filters.append(AuditLog.actor_type == norm_actor)

    norm_start = _normalize_utc(start_date)
    norm_end = _normalize_utc(end_date)
    if norm_start and norm_end and norm_start > norm_end:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="start_date must be earlier than or equal to end_date.",
        )
    if norm_start is not None:
        filters.append(AuditLog.created_at >= norm_start)
    if norm_end is not None:
        filters.append(AuditLog.created_at <= norm_end)

    count_stmt = select(func.count(AuditLog.id))
    query_stmt = select(AuditLog)
    for clause in filters:
        count_stmt = count_stmt.where(clause)
        query_stmt = query_stmt.where(clause)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            query_stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .offset(skip)
            .limit(limit)
        )
        .scalars()
        .all()
    )

    referenced_agent_ids = {r.agent_id for r in rows if r.agent_id is not None}
    agent_names_by_id: Dict[int, str] = {}
    if referenced_agent_ids:
        for aid, aname in db.execute(
            select(Agent.id, Agent.name).where(Agent.id.in_(referenced_agent_ids))
        ).all():
            agent_names_by_id[aid] = aname

    return AuditLogListResponse(
        items=[_serialize_audit_row(row, agent_names_by_id) for row in rows],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.get("/{audit_id}", response_model=AuditLogResponse)
def get_audit_log(
    audit_id: int,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AuditLogResponse:
    """Return a single AuditLog entry by ID."""
    row = db.execute(
        select(AuditLog).where(AuditLog.id == audit_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Audit log entry not found.",
        )

    agent_names_by_id: Dict[int, str] = {}
    if row.agent_id is not None:
        agent_name = db.execute(
            select(Agent.name).where(Agent.id == row.agent_id)
        ).scalar_one_or_none()
        if agent_name is not None:
            agent_names_by_id[row.agent_id] = agent_name

    return _serialize_audit_row(row, agent_names_by_id)
