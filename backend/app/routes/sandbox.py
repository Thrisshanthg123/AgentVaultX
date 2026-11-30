"""Admin-protected isolated sandbox simulation routes (/api/sandbox)."""

from typing import Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Agent, DatabaseConnection, SandboxSession, User
from app.schemas.sandbox import (
    SandboxSessionListResponse,
    SandboxSessionResponse,
    SandboxSimulateRequest,
)
from app.security.dependencies import require_admin
from app.security.policy_engine import VALID_POLICY_EFFECTS
from app.services.sandbox_service import (
    serialize_sandbox_session,
    simulate_query_in_sandbox,
)

VALID_SANDBOX_STATUSES = frozenset({"COMPLETED", "BLOCKED", "TIMEOUT", "ERROR"})

router = APIRouter(
    prefix="/api/sandbox",
    tags=["Sandbox"],
    dependencies=[Depends(require_admin)],
)


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


@router.post("/simulate", response_model=SandboxSessionResponse)
def simulate_sandbox_query(
    request: Request,
    payload: SandboxSimulateRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> SandboxSessionResponse:
    """Copy target SQLite DB via backup API, run in transaction, capture before/after state, and ROLLBACK."""
    return simulate_query_in_sandbox(
        db,
        admin=admin,
        payload=payload,
        ip_address=_client_ip(request),
    )


@router.get("/sessions", response_model=SandboxSessionListResponse)
def list_sandbox_sessions(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    agent_id: Optional[int] = Query(default=None, ge=1),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    policy_decision: Optional[str] = Query(default=None),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> SandboxSessionListResponse:
    """Return paginated sandbox simulation sessions (every session is strictly SIMULATED)."""
    filters = []
    if agent_id is not None:
        filters.append(SandboxSession.agent_id == agent_id)
    if status_filter is not None and status_filter.strip():
        norm_status = status_filter.strip().upper()
        if norm_status not in VALID_SANDBOX_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid status filter. Allowed: COMPLETED, BLOCKED, TIMEOUT, ERROR.",
            )
        filters.append(SandboxSession.status == norm_status)
    if policy_decision is not None and policy_decision.strip():
        norm_dec = policy_decision.strip().upper()
        if norm_dec not in VALID_POLICY_EFFECTS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid policy_decision filter. Allowed: ALLOW, BLOCK, REQUIRE_APPROVAL.",
            )
        filters.append(SandboxSession.policy_decision == norm_dec)

    count_stmt = select(func.count(SandboxSession.id))
    query_stmt = select(SandboxSession)
    for clause in filters:
        count_stmt = count_stmt.where(clause)
        query_stmt = query_stmt.where(clause)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            query_stmt.order_by(SandboxSession.created_at.desc(), SandboxSession.id.desc())
            .offset(skip)
            .limit(limit)
        )
        .scalars()
        .all()
    )

    agent_ids = {r.agent_id for r in rows if r.agent_id is not None}
    db_ids = {r.database_connection_id for r in rows if r.database_connection_id is not None}

    agent_names: Dict[int, str] = {}
    if agent_ids:
        for aid, aname in db.execute(
            select(Agent.id, Agent.name).where(Agent.id.in_(agent_ids))
        ).all():
            agent_names[aid] = aname

    db_names: Dict[int, str] = {}
    if db_ids:
        for did, dname in db.execute(
            select(DatabaseConnection.id, DatabaseConnection.name).where(
                DatabaseConnection.id.in_(db_ids)
            )
        ).all():
            db_names[did] = dname

    return SandboxSessionListResponse(
        items=[
            serialize_sandbox_session(
                row,
                agent_name=agent_names.get(row.agent_id) if row.agent_id else None,
                database_name=(
                    db_names.get(row.database_connection_id)
                    if row.database_connection_id
                    else "demo-database"
                ),
            )
            for row in rows
        ],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.get("/{session_id}", response_model=SandboxSessionResponse)
def get_sandbox_session(
    session_id: int,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> SandboxSessionResponse:
    """Return full details of a single SandboxSession record."""
    row = db.execute(
        select(SandboxSession).where(SandboxSession.id == session_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Sandbox session not found.",
        )

    agent_name: Optional[str] = None
    if row.agent_id is not None:
        agent_name = db.execute(
            select(Agent.name).where(Agent.id == row.agent_id)
        ).scalar_one_or_none()

    db_name: Optional[str] = None
    if row.database_connection_id is not None:
        db_name = db.execute(
            select(DatabaseConnection.name).where(
                DatabaseConnection.id == row.database_connection_id
            )
        ).scalar_one_or_none()

    return serialize_sandbox_session(
        row,
        agent_name=agent_name,
        database_name=db_name or "demo-database",
    )
