"""Admin-protected CRUD and API key lifecycle routes for AI agents (/api/agents)."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Agent, AuditLog, DatabaseConnection, User, utcnow
from app.schemas.agent import (
    AgentCreate,
    AgentCreatedResponse,
    AgentListResponse,
    AgentResponse,
    AgentUpdate,
)
from app.security.api_keys import generate_agent_api_key
from app.security.dependencies import require_admin

router = APIRouter(
    prefix="/api/agents",
    tags=["Agents"],
    dependencies=[Depends(require_admin)],
)


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _verify_database_connection_exists(
    db: Session,
    database_connection_id: Optional[int],
) -> None:
    if database_connection_id is None:
        return
    exists = db.execute(
        select(DatabaseConnection.id).where(
            DatabaseConnection.id == database_connection_id
        )
    ).scalar_one_or_none()
    if exists is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Referenced database connection was not found.",
        )


def _get_agent_or_404(db: Session, agent_id: int) -> Agent:
    agent = db.execute(select(Agent).where(Agent.id == agent_id)).scalar_one_or_none()
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Agent not found.",
        )
    return agent


@router.get("", response_model=AgentListResponse)
def list_agents(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    is_active: Optional[bool] = Query(default=None),
    database_connection_id: Optional[int] = Query(default=None, ge=1),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AgentListResponse:
    """Return paginated registered agents without ever exposing API keys or hashes."""
    filters = []
    if is_active is not None:
        filters.append(Agent.is_active.is_(is_active))
    if database_connection_id is not None:
        filters.append(Agent.database_connection_id == database_connection_id)

    count_stmt = select(func.count(Agent.id))
    query_stmt = select(Agent)
    for clause in filters:
        count_stmt = count_stmt.where(clause)
        query_stmt = query_stmt.where(clause)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(query_stmt.order_by(Agent.id.asc()).offset(skip).limit(limit))
        .scalars()
        .all()
    )
    return AgentListResponse(
        items=[AgentResponse.model_validate(row) for row in rows],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.post(
    "",
    response_model=AgentCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_agent(
    request: Request,
    payload: AgentCreate,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AgentCreatedResponse:
    """Register a new AI agent, persist only key prefix + Argon2id hash, and return raw key ONCE."""
    existing = db.execute(
        select(Agent.id).where(Agent.name == payload.name)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Agent '{payload.name}' already exists.",
        )

    _verify_database_connection_exists(db, payload.database_connection_id)

    raw_key, key_prefix, key_hash = generate_agent_api_key()

    agent = Agent(
        name=payload.name,
        description=payload.description,
        api_key_prefix=key_prefix,
        api_key_hash=key_hash,
        access_mode=payload.access_mode,
        allowed_tables=payload.allowed_tables,
        denied_tables=payload.denied_tables,
        database_connection_id=payload.database_connection_id,
        is_active=payload.is_active,
        revoked_at=None,
        created_by_user_id=admin.id,
    )
    db.add(agent)
    db.flush()

    db.add(
        AuditLog(
            event_type="AGENT_CREATED",
            actor_type="admin",
            user_id=admin.id,
            agent_id=agent.id,
            database_connection_id=agent.database_connection_id,
            reason=f"Created agent '{agent.name}' ({agent.access_mode})",
            details={
                "name": agent.name,
                "api_key_prefix": agent.api_key_prefix,
                "access_mode": agent.access_mode,
                "allowed_tables": agent.allowed_tables,
                "denied_tables": agent.denied_tables,
                "is_active": agent.is_active,
            },
            ip_address=_client_ip(request),
        )
    )
    db.commit()
    db.refresh(agent)

    base_data = AgentResponse.model_validate(agent).model_dump()
    return AgentCreatedResponse(**base_data, api_key=raw_key)


@router.get("/{agent_id}", response_model=AgentResponse)
def get_agent(
    agent_id: int,
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AgentResponse:
    """Return metadata for a single agent (never returns plaintext api_key or api_key_hash)."""
    agent = _get_agent_or_404(db, agent_id)
    return AgentResponse.model_validate(agent)


@router.patch("/{agent_id}", response_model=AgentResponse)
def update_agent(
    agent_id: int,
    request: Request,
    payload: AgentUpdate,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AgentResponse:
    """Partially update an agent's permissions, status, or key revocation state."""
    agent = _get_agent_or_404(db, agent_id)

    explicit_fields = payload.model_fields_set
    if not explicit_fields:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="At least one agent field must be provided for update.",
        )
    if "revoke_key" in explicit_fields and payload.revoke_key is False:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Revoked API keys cannot be un-revoked; rotate the key instead.",
        )

    if "name" in explicit_fields and payload.name is not None and payload.name != agent.name:
        dup = db.execute(
            select(Agent.id).where(Agent.name == payload.name, Agent.id != agent.id)
        ).scalar_one_or_none()
        if dup is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Agent '{payload.name}' already exists.",
            )
        agent.name = payload.name

    if "database_connection_id" in explicit_fields:
        _verify_database_connection_exists(db, payload.database_connection_id)
        agent.database_connection_id = payload.database_connection_id

    if "description" in explicit_fields:
        agent.description = payload.description
    if "access_mode" in explicit_fields and payload.access_mode is not None:
        agent.access_mode = payload.access_mode
    if "allowed_tables" in explicit_fields and payload.allowed_tables is not None:
        agent.allowed_tables = payload.allowed_tables
    if "denied_tables" in explicit_fields and payload.denied_tables is not None:
        agent.denied_tables = payload.denied_tables
    if "is_active" in explicit_fields and payload.is_active is not None:
        agent.is_active = payload.is_active
    if payload.revoke_key is True and agent.revoked_at is None:
        agent.revoked_at = utcnow()

    db.flush()

    db.add(
        AuditLog(
            event_type="AGENT_UPDATED",
            actor_type="admin",
            user_id=admin.id,
            agent_id=agent.id,
            database_connection_id=agent.database_connection_id,
            reason=f"Updated agent '{agent.name}'",
            details={
                "updated_fields": sorted(explicit_fields),
                "access_mode": agent.access_mode,
                "allowed_tables": agent.allowed_tables,
                "denied_tables": agent.denied_tables,
                "is_active": agent.is_active,
                "is_key_revoked": agent.revoked_at is not None,
            },
            ip_address=_client_ip(request),
        )
    )
    db.commit()
    db.refresh(agent)
    return AgentResponse.model_validate(agent)


@router.post("/{agent_id}/revoke-key", response_model=AgentResponse)
def revoke_agent_api_key(
    agent_id: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AgentResponse:
    """Revoke an agent's active API key immediately without deleting the agent."""
    agent = _get_agent_or_404(db, agent_id)
    if agent.revoked_at is None:
        agent.revoked_at = utcnow()
        db.flush()

    db.add(
        AuditLog(
            event_type="AGENT_KEY_REVOKED",
            actor_type="admin",
            user_id=admin.id,
            agent_id=agent.id,
            database_connection_id=agent.database_connection_id,
            reason=f"Revoked API key for agent '{agent.name}'",
            details={
                "name": agent.name,
                "api_key_prefix": agent.api_key_prefix,
            },
            ip_address=_client_ip(request),
        )
    )
    db.commit()
    db.refresh(agent)
    return AgentResponse.model_validate(agent)


@router.post("/{agent_id}/rotate-key", response_model=AgentCreatedResponse)
def rotate_agent_api_key(
    agent_id: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AgentCreatedResponse:
    """Issue a new random API key, invalidate the previous key, and return the new key ONCE."""
    agent = _get_agent_or_404(db, agent_id)
    previous_prefix = agent.api_key_prefix
    raw_key, new_prefix, new_hash = generate_agent_api_key()

    agent.api_key_prefix = new_prefix
    agent.api_key_hash = new_hash
    agent.revoked_at = None
    db.flush()

    db.add(
        AuditLog(
            event_type="AGENT_KEY_ROTATED",
            actor_type="admin",
            user_id=admin.id,
            agent_id=agent.id,
            database_connection_id=agent.database_connection_id,
            reason=f"Rotated API key for agent '{agent.name}'",
            details={
                "name": agent.name,
                "previous_key_prefix": previous_prefix,
                "new_key_prefix": new_prefix,
            },
            ip_address=_client_ip(request),
        )
    )
    db.commit()
    db.refresh(agent)

    base_data = AgentResponse.model_validate(agent).model_dump()
    return AgentCreatedResponse(**base_data, api_key=raw_key)


@router.delete("/{agent_id}")
def delete_agent(
    agent_id: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    """Delete an AI agent and record an audit log entry."""
    agent = _get_agent_or_404(db, agent_id)
    deleted_name = agent.name
    target_db_id = agent.database_connection_id
    key_prefix = agent.api_key_prefix

    db.delete(agent)
    db.flush()

    db.add(
        AuditLog(
            event_type="AGENT_DELETED",
            actor_type="admin",
            user_id=admin.id,
            agent_id=None,
            database_connection_id=target_db_id,
            reason=f"Deleted agent '{deleted_name}'",
            details={
                "deleted_id": agent_id,
                "name": deleted_name,
                "api_key_prefix": key_prefix,
            },
            ip_address=_client_ip(request),
        )
    )
    db.commit()
    return {"message": f"Agent '{deleted_name}' deleted."}
