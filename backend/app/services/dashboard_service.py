"""Real database-backed aggregation service for `/api/dashboard/*` endpoints."""

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

from fastapi import HTTPException, status
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.models import (
    Agent,
    ApprovalRequest,
    AuditLog,
    DatabaseConnection,
    Policy,
    QueryRequest,
    SandboxSession,
    utcnow,
)
from app.schemas.dashboard import (
    ActivityBucket,
    DashboardActivityResponse,
    DashboardSecurityEventsResponse,
    DashboardStatsResponse,
    RecentActivityItem,
    SecurityEventItem,
    TimeRangeLiteral,
    TopAgentMetric,
)
from app.services.approval_service import expire_stale_approvals

VALID_TIME_RANGES: Dict[str, timedelta] = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}

SECURITY_EVENT_TYPES = frozenset(
    {
        "AUTH_LOGIN_FAILURE",
        "PASSKEY_LOGIN_FAILURE",
        "PASSKEY_ENROLLMENT_FAILURE",
        "AGENT_KEY_REVOKED",
        "AGENT_KEY_ROTATED",
        "QUERY_BLOCKED",
        "QUERY_APPROVAL_REQUIRED",
        "QUERY_EXECUTION_FAILED",
        "APPROVAL_REJECTED",
        "APPROVAL_EXPIRED",
        "APPROVAL_TAMPER_DETECTED",
        "APPROVAL_REUSE_BLOCKED",
        "APPROVAL_EXECUTION_FAILED",
        "SELF_APPROVAL_BLOCKED",
        "UNAPPROVED_EXECUTION_BLOCKED",
        "CROSS_AGENT_STATUS_DENIED",
        "SANDBOX_SIMULATION_BLOCKED",
        "SANDBOX_SIMULATION_FAILED",
    }
)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def resolve_dashboard_window(
    raw_time_range: Optional[str],
    *,
    now: Optional[datetime] = None,
) -> Tuple[TimeRangeLiteral, datetime, datetime]:
    """Validate `24h` | `7d` | `30d` time range and return `(range_key, window_start, window_end)`."""
    cleaned = (raw_time_range or "24h").strip().lower()
    if cleaned not in VALID_TIME_RANGES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid time range. Allowed values: 24h, 7d, 30d.",
        )
    window_end = _ensure_utc(now or utcnow())
    window_start = window_end - VALID_TIME_RANGES[cleaned]
    return cleaned, window_start, window_end  # type: ignore[return-value]


def _query_top_agents(
    db: Session,
    *,
    window_start: datetime,
    limit: int = 10,
) -> List[TopAgentMetric]:
    """Aggregate real per-agent query, decision, and high/critical risk counts within the window."""
    stmt = (
        select(
            Agent.id.label("agent_id"),
            Agent.name.label("agent_name"),
            Agent.is_active.label("is_active"),
            func.count(QueryRequest.id).label("total_queries"),
            func.coalesce(
                func.sum(case((QueryRequest.decision == "ALLOW", 1), else_=0)), 0
            ).label("allowed_count"),
            func.coalesce(
                func.sum(case((QueryRequest.decision == "BLOCK", 1), else_=0)), 0
            ).label("blocked_count"),
            func.coalesce(
                func.sum(
                    case((QueryRequest.decision == "REQUIRE_APPROVAL", 1), else_=0)
                ),
                0,
            ).label("approval_required_count"),
            func.coalesce(
                func.sum(
                    case(
                        (QueryRequest.risk_category.in_(("HIGH", "CRITICAL")), 1),
                        else_=0,
                    )
                ),
                0,
            ).label("high_or_critical_count"),
        )
        .join(QueryRequest, QueryRequest.agent_id == Agent.id)
        .where(QueryRequest.created_at >= window_start)
        .group_by(Agent.id, Agent.name, Agent.is_active)
        .order_by(func.count(QueryRequest.id).desc(), Agent.id.asc())
        .limit(limit)
    )

    rows = db.execute(stmt).all()
    return [
        TopAgentMetric(
            agent_id=int(r.agent_id),
            agent_name=str(r.agent_name),
            is_active=bool(r.is_active),
            total_queries=int(r.total_queries or 0),
            allowed_count=int(r.allowed_count or 0),
            blocked_count=int(r.blocked_count or 0),
            approval_required_count=int(r.approval_required_count or 0),
            high_or_critical_count=int(r.high_or_critical_count or 0),
        )
        for r in rows
    ]


def build_dashboard_stats(
    db: Session,
    *,
    time_range: Optional[str] = None,
) -> DashboardStatsResponse:
    """Compute real database totals, decision splits, risk counts, pending approvals, and top agents."""
    expire_stale_approvals(db)
    resolved_range, window_start, window_end = resolve_dashboard_window(time_range)

    agg_row = db.execute(
        select(
            func.count(QueryRequest.id).label("total_queries"),
            func.coalesce(
                func.sum(case((QueryRequest.decision == "ALLOW", 1), else_=0)), 0
            ).label("allowed_queries"),
            func.coalesce(
                func.sum(case((QueryRequest.decision == "BLOCK", 1), else_=0)), 0
            ).label("blocked_queries"),
            func.coalesce(
                func.sum(
                    case((QueryRequest.decision == "REQUIRE_APPROVAL", 1), else_=0)
                ),
                0,
            ).label("approval_required_queries"),
            func.coalesce(
                func.sum(
                    case((QueryRequest.execution_status == "EXECUTED", 1), else_=0)
                ),
                0,
            ).label("executed_queries"),
            func.coalesce(
                func.sum(case((QueryRequest.risk_category == "LOW", 1), else_=0)), 0
            ).label("low_risk_queries"),
            func.coalesce(
                func.sum(case((QueryRequest.risk_category == "MEDIUM", 1), else_=0)), 0
            ).label("medium_risk_queries"),
            func.coalesce(
                func.sum(case((QueryRequest.risk_category == "HIGH", 1), else_=0)), 0
            ).label("high_risk_queries"),
            func.coalesce(
                func.sum(case((QueryRequest.risk_category == "CRITICAL", 1), else_=0)), 0
            ).label("critical_risk_queries"),
        ).where(QueryRequest.created_at >= window_start)
    ).one()

    total_queries = int(agg_row.total_queries or 0)
    allowed_queries = int(agg_row.allowed_queries or 0)
    blocked_queries = int(agg_row.blocked_queries or 0)
    approval_required_queries = int(agg_row.approval_required_queries or 0)
    executed_queries = int(agg_row.executed_queries or 0)
    low_risk = int(agg_row.low_risk_queries or 0)
    medium_risk = int(agg_row.medium_risk_queries or 0)
    high_risk = int(agg_row.high_risk_queries or 0)
    critical_risk = int(agg_row.critical_risk_queries or 0)

    pending_approvals = int(
        db.execute(
            select(func.count(ApprovalRequest.id)).where(
                ApprovalRequest.status == "PENDING"
            )
        ).scalar_one()
    )

    total_agents = int(db.execute(select(func.count(Agent.id))).scalar_one())
    active_agents = int(
        db.execute(
            select(func.count(Agent.id)).where(Agent.is_active.is_(True))
        ).scalar_one()
    )

    total_databases = int(
        db.execute(select(func.count(DatabaseConnection.id))).scalar_one()
    )
    active_databases = int(
        db.execute(
            select(func.count(DatabaseConnection.id)).where(
                DatabaseConnection.is_active.is_(True)
            )
        ).scalar_one()
    )

    total_policies = int(db.execute(select(func.count(Policy.id))).scalar_one())
    active_policies = int(
        db.execute(
            select(func.count(Policy.id)).where(Policy.is_active.is_(True))
        ).scalar_one()
    )

    sandbox_simulations = int(
        db.execute(
            select(func.count(SandboxSession.id)).where(
                SandboxSession.created_at >= window_start
            )
        ).scalar_one()
    )

    top_agents = _query_top_agents(db, window_start=window_start, limit=10)

    return DashboardStatsResponse(
        time_range=resolved_range,
        window_start=window_start,
        window_end=window_end,
        total_queries=total_queries,
        allowed_queries=allowed_queries,
        blocked_queries=blocked_queries,
        approval_required_queries=approval_required_queries,
        executed_queries=executed_queries,
        high_risk_queries=high_risk,
        critical_risk_queries=critical_risk,
        high_or_critical_risk_queries=high_risk + critical_risk,
        pending_approvals=pending_approvals,
        total_agents=total_agents,
        active_agents=active_agents,
        total_databases=total_databases,
        active_databases=active_databases,
        total_policies=total_policies,
        active_policies=active_policies,
        sandbox_simulations=sandbox_simulations,
        decisions={
            "ALLOW": allowed_queries,
            "BLOCK": blocked_queries,
            "REQUIRE_APPROVAL": approval_required_queries,
        },
        risk_breakdown={
            "LOW": low_risk,
            "MEDIUM": medium_risk,
            "HIGH": high_risk,
            "CRITICAL": critical_risk,
        },
        top_agents=top_agents,
    )


def build_dashboard_activity(
    db: Session,
    *,
    time_range: Optional[str] = None,
    limit: int = 20,
) -> DashboardActivityResponse:
    """Build real hourly/daily query buckets, top agents, and recent queries within the time window."""
    expire_stale_approvals(db)
    resolved_range, window_start, window_end = resolve_dashboard_window(time_range)

    # Construct contiguous buckets across [window_start, window_end]
    is_hourly = resolved_range == "24h"
    if is_hourly:
        bucket_step = timedelta(hours=1)
        aligned_end = window_end.replace(minute=0, second=0, microsecond=0)
        bucket_count = 24
        aligned_start = aligned_end - timedelta(hours=bucket_count - 1)
    else:
        bucket_step = timedelta(days=1)
        aligned_end = window_end.replace(hour=0, minute=0, second=0, microsecond=0)
        bucket_count = 7 if resolved_range == "7d" else 30
        aligned_start = aligned_end - timedelta(days=bucket_count - 1)

    bucket_map: Dict[datetime, Dict[str, int]] = {}
    ordered_starts: List[datetime] = []
    for idx in range(bucket_count):
        b_start = aligned_start + (bucket_step * idx)
        ordered_starts.append(b_start)
        bucket_map[b_start] = {
            "total": 0,
            "allowed": 0,
            "blocked": 0,
            "require_approval": 0,
            "high_or_critical": 0,
        }

    window_events = db.execute(
        select(
            QueryRequest.created_at,
            QueryRequest.decision,
            QueryRequest.risk_category,
        ).where(QueryRequest.created_at >= window_start)
    ).all()

    for created_at, decision, risk_cat in window_events:
        if created_at is None:
            continue
        utc_dt = _ensure_utc(created_at)
        key_dt = (
            utc_dt.replace(minute=0, second=0, microsecond=0)
            if is_hourly
            else utc_dt.replace(hour=0, minute=0, second=0, microsecond=0)
        )
        if key_dt < aligned_start:
            key_dt = aligned_start
        elif key_dt > aligned_end:
            key_dt = aligned_end

        slot = bucket_map.get(key_dt)
        if slot is None:
            continue
        slot["total"] += 1
        if decision == "ALLOW":
            slot["allowed"] += 1
        elif decision == "BLOCK":
            slot["blocked"] += 1
        elif decision == "REQUIRE_APPROVAL":
            slot["require_approval"] += 1
        if risk_cat in ("HIGH", "CRITICAL"):
            slot["high_or_critical"] += 1

    buckets = [
        ActivityBucket(
            bucket_start=b_start,
            label=(
                b_start.strftime("%H:%M")
                if is_hourly
                else b_start.strftime("%Y-%m-%d")
            ),
            **bucket_map[b_start],
        )
        for b_start in ordered_starts
    ]

    recent_rows = (
        db.execute(
            select(QueryRequest)
            .options(
                selectinload(QueryRequest.agent),
                selectinload(QueryRequest.database_connection),
            )
            .where(QueryRequest.created_at >= window_start)
            .order_by(QueryRequest.created_at.desc(), QueryRequest.id.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )

    recent_queries = [
        RecentActivityItem(
            id=row.id,
            agent_id=row.agent_id,
            agent_name=row.agent.name if row.agent is not None else None,
            database_connection_id=row.database_connection_id,
            database_name=(
                row.database_connection.name
                if row.database_connection is not None
                else None
            ),
            operation_type=row.operation_type,
            tables_accessed=list(row.tables_accessed or []),
            decision=row.decision,
            risk_score=row.risk_score,
            risk_category=row.risk_category,
            execution_status=row.execution_status,
            created_at=row.created_at,
        )
        for row in recent_rows
    ]

    top_agents = _query_top_agents(db, window_start=window_start, limit=10)

    return DashboardActivityResponse(
        time_range=resolved_range,
        window_start=window_start,
        window_end=window_end,
        buckets=buckets,
        top_agents=top_agents,
        recent_queries=recent_queries,
    )


def build_dashboard_security_events(
    db: Session,
    *,
    time_range: Optional[str] = None,
    limit: int = 25,
) -> DashboardSecurityEventsResponse:
    """Return real blocked, high/critical-risk, and security audit events within the time window."""
    expire_stale_approvals(db)
    resolved_range, window_start, window_end = resolve_dashboard_window(time_range)

    security_filter = or_(
        AuditLog.decision.in_(("BLOCK", "REQUIRE_APPROVAL")),
        AuditLog.risk_category.in_(("HIGH", "CRITICAL")),
        AuditLog.event_type.in_(SECURITY_EVENT_TYPES),
    )

    agg_row = db.execute(
        select(
            func.count(AuditLog.id).label("total"),
            func.coalesce(
                func.sum(case((AuditLog.decision == "BLOCK", 1), else_=0)), 0
            ).label("blocked_count"),
            func.coalesce(
                func.sum(
                    case((AuditLog.risk_category.in_(("HIGH", "CRITICAL")), 1), else_=0)
                ),
                0,
            ).label("high_or_critical_count"),
        ).where(AuditLog.created_at >= window_start, security_filter)
    ).one()

    rows = (
        db.execute(
            select(AuditLog)
            .where(AuditLog.created_at >= window_start, security_filter)
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )

    agent_ids = {r.agent_id for r in rows if r.agent_id is not None}
    agent_names: Dict[int, str] = {}
    if agent_ids:
        for aid, aname in db.execute(
            select(Agent.id, Agent.name).where(Agent.id.in_(agent_ids))
        ).all():
            agent_names[aid] = aname

    items = [
        SecurityEventItem(
            id=row.id,
            event_type=row.event_type,
            actor_type=row.actor_type,
            agent_id=row.agent_id,
            agent_name=agent_names.get(row.agent_id) if row.agent_id is not None else None,
            query_request_id=row.query_request_id,
            decision=row.decision,
            risk_score=row.risk_score,
            risk_category=row.risk_category,
            reason=row.reason,
            created_at=row.created_at,
        )
        for row in rows
    ]

    return DashboardSecurityEventsResponse(
        time_range=resolved_range,
        window_start=window_start,
        window_end=window_end,
        total=int(agg_row.total or 0),
        blocked_count=int(agg_row.blocked_count or 0),
        high_or_critical_count=int(agg_row.high_or_critical_count or 0),
        items=items,
    )
