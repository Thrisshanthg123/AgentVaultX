"""Admin-protected CRUD routes for default-deny access-control policies (/api/policies)."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Agent, AuditLog, DatabaseConnection, Policy, User
from app.schemas.policy import (
    PolicyCreate,
    PolicyListResponse,
    PolicyResponse,
    PolicyUpdate,
)
from app.security.dependencies import require_admin
from app.security.policy_engine import VALID_POLICY_EFFECTS

router = APIRouter(
    prefix="/api/policies",
    tags=["Policies"],
    dependencies=[Depends(require_admin)],
)


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _verify_foreign_references(
    db: Session,
    *,
    agent_id: Optional[int],
    database_connection_id: Optional[int],
) -> None:
    """Ensure referenced agent_id and database_connection_id exist if provided."""
    if agent_id is not None:
        agent_row = db.execute(
            select(Agent.id).where(Agent.id == agent_id)
        ).scalar_one_or_none()
        if agent_row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Referenced agent was not found.",
            )

    if database_connection_id is not None:
        db_row = db.execute(
            select(DatabaseConnection.id).where(
                DatabaseConnection.id == database_connection_id
            )
        ).scalar_one_or_none()
        if db_row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Referenced database connection was not found.",
            )


@router.get("", response_model=PolicyListResponse)
def list_policies(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    agent_id: Optional[int] = Query(default=None, ge=1),
    database_connection_id: Optional[int] = Query(default=None, ge=1),
    effect: Optional[str] = Query(default=None),
    is_active: Optional[bool] = Query(default=None),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> PolicyListResponse:
    """Return paginated access-control policies ordered by priority descending."""
    filters = []
    if agent_id is not None:
        filters.append(Policy.agent_id == agent_id)
    if database_connection_id is not None:
        filters.append(Policy.database_connection_id == database_connection_id)
    if effect is not None:
        norm_effect = effect.strip().upper()
        if norm_effect not in VALID_POLICY_EFFECTS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid policy effect filter.",
            )
        filters.append(Policy.effect == norm_effect)
    if is_active is not None:
        filters.append(Policy.is_active.is_(is_active))

    count_stmt = select(func.count(Policy.id))
    query_stmt = select(Policy)
    for clause in filters:
        count_stmt = count_stmt.where(clause)
        query_stmt = query_stmt.where(clause)

    total = db.execute(count_stmt).scalar_one()
    rows = (
        db.execute(
            query_stmt.order_by(Policy.priority.desc(), Policy.id.asc())
            .offset(skip)
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return PolicyListResponse(
        items=[PolicyResponse.model_validate(row) for row in rows],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.post(
    "",
    response_model=PolicyResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_policy(
    request: Request,
    payload: PolicyCreate,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> PolicyResponse:
    """Create a validated access-control policy and record an immutable audit log."""
    existing = db.execute(
        select(Policy.id).where(Policy.name == payload.name)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Policy '{payload.name}' already exists.",
        )

    _verify_foreign_references(
        db,
        agent_id=payload.agent_id,
        database_connection_id=payload.database_connection_id,
    )

    policy = Policy(
        name=payload.name,
        description=payload.description,
        agent_id=payload.agent_id,
        database_connection_id=payload.database_connection_id,
        effect=payload.effect,
        priority=payload.priority,
        allowed_operations=payload.allowed_operations,
        target_tables=payload.target_tables,
        conditions=payload.conditions,
        is_active=payload.is_active,
        created_by_user_id=admin.id,
    )
    db.add(policy)
    db.flush()

    db.add(
        AuditLog(
            event_type="POLICY_CREATED",
            actor_type="admin",
            user_id=admin.id,
            agent_id=policy.agent_id,
            database_connection_id=policy.database_connection_id,
            policy_id=policy.id,
            decision=policy.effect,
            reason=f"Created policy '{policy.name}' ({policy.effect}, priority {policy.priority})",
            details={
                "name": policy.name,
                "effect": policy.effect,
                "priority": policy.priority,
                "allowed_operations": policy.allowed_operations,
                "target_tables": policy.target_tables,
                "conditions": policy.conditions,
                "is_active": policy.is_active,
            },
            ip_address=_client_ip(request),
        )
    )
    db.commit()
    db.refresh(policy)

    return PolicyResponse.model_validate(policy)


@router.put("/{policy_id}", response_model=PolicyResponse)
def update_policy(
    policy_id: int,
    request: Request,
    payload: PolicyUpdate,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> PolicyResponse:
    """Update an existing access-control policy and record an audit log."""
    policy = db.execute(
        select(Policy).where(Policy.id == policy_id)
    ).scalar_one_or_none()
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found.",
        )

    explicit_fields = payload.model_fields_set
    if not explicit_fields:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="At least one policy field must be provided for update.",
        )

    if "name" in explicit_fields and payload.name is not None and payload.name != policy.name:
        dup = db.execute(
            select(Policy.id).where(Policy.name == payload.name, Policy.id != policy.id)
        ).scalar_one_or_none()
        if dup is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Policy '{payload.name}' already exists.",
            )
        policy.name = payload.name

    next_agent_id = payload.agent_id if "agent_id" in explicit_fields else policy.agent_id
    next_db_id = (
        payload.database_connection_id
        if "database_connection_id" in explicit_fields
        else policy.database_connection_id
    )
    _verify_foreign_references(
        db,
        agent_id=next_agent_id,
        database_connection_id=next_db_id,
    )

    if "description" in explicit_fields:
        policy.description = payload.description
    if "agent_id" in explicit_fields:
        policy.agent_id = payload.agent_id
    if "database_connection_id" in explicit_fields:
        policy.database_connection_id = payload.database_connection_id
    if "effect" in explicit_fields and payload.effect is not None:
        policy.effect = payload.effect
    if "priority" in explicit_fields and payload.priority is not None:
        policy.priority = payload.priority
    if "allowed_operations" in explicit_fields and payload.allowed_operations is not None:
        policy.allowed_operations = payload.allowed_operations
    if "target_tables" in explicit_fields and payload.target_tables is not None:
        policy.target_tables = payload.target_tables
    if "conditions" in explicit_fields and payload.conditions is not None:
        policy.conditions = payload.conditions
    if "is_active" in explicit_fields and payload.is_active is not None:
        policy.is_active = payload.is_active

    db.flush()

    db.add(
        AuditLog(
            event_type="POLICY_UPDATED",
            actor_type="admin",
            user_id=admin.id,
            agent_id=policy.agent_id,
            database_connection_id=policy.database_connection_id,
            policy_id=policy.id,
            decision=policy.effect,
            reason=f"Updated policy '{policy.name}' ({policy.effect}, priority {policy.priority})",
            details={
                "updated_fields": sorted(explicit_fields),
                "effect": policy.effect,
                "priority": policy.priority,
                "allowed_operations": policy.allowed_operations,
                "target_tables": policy.target_tables,
                "conditions": policy.conditions,
                "is_active": policy.is_active,
            },
            ip_address=_client_ip(request),
        )
    )
    db.commit()
    db.refresh(policy)

    return PolicyResponse.model_validate(policy)


@router.delete("/{policy_id}")
def delete_policy(
    policy_id: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    """Delete an access-control policy and record an audit log."""
    policy = db.execute(
        select(Policy).where(Policy.id == policy_id)
    ).scalar_one_or_none()
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Policy not found.",
        )

    deleted_name = policy.name
    deleted_effect = policy.effect
    target_agent_id = policy.agent_id
    target_db_id = policy.database_connection_id

    db.delete(policy)
    db.flush()

    db.add(
        AuditLog(
            event_type="POLICY_DELETED",
            actor_type="admin",
            user_id=admin.id,
            agent_id=target_agent_id,
            database_connection_id=target_db_id,
            policy_id=None,
            decision=deleted_effect,
            reason=f"Deleted policy '{deleted_name}'",
            details={
                "deleted_id": policy_id,
                "name": deleted_name,
                "effect": deleted_effect,
            },
            ip_address=_client_ip(request),
        )
    )
    db.commit()

    return {"message": f"Policy '{deleted_name}' deleted."}
