"""Admin-protected routes for managing encrypted target database connections."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, inspect, select, text
from sqlalchemy.orm import Session

from app.database import build_engine, get_db
from app.models import AuditLog, DatabaseConnection, User
from app.schemas.database_connection import (
    DatabaseConnectionCreate,
    DatabaseConnectionListResponse,
    DatabaseConnectionResponse,
    DatabaseConnectionTestRequest,
    DatabaseConnectionTestResponse,
)
from app.security.dependencies import require_admin
from app.security.encryption import decrypt_connection_url, encrypt_connection_url
from app.utils.db_adapter import detect_database_type

router = APIRouter(
    prefix="/api/databases",
    tags=["Databases"],
    dependencies=[Depends(require_admin)],
)


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _probe_database_connectivity(connection_url: str) -> List[str]:
    """Run a non-destructive SELECT 1 and inspect table names on a target DB."""
    engine = build_engine(connection_url)
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            inspector = inspect(conn)
            return sorted(inspector.get_table_names())
    finally:
        engine.dispose()


@router.get("", response_model=DatabaseConnectionListResponse)
def list_database_connections(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DatabaseConnectionListResponse:
    """List registered target databases without exposing encrypted credentials."""
    total = db.execute(select(func.count(DatabaseConnection.id))).scalar_one()
    rows = (
        db.execute(
            select(DatabaseConnection)
            .order_by(DatabaseConnection.id.asc())
            .offset(skip)
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return DatabaseConnectionListResponse(
        items=[DatabaseConnectionResponse.model_validate(row) for row in rows],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.post(
    "",
    response_model=DatabaseConnectionResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_database_connection(
    request: Request,
    payload: DatabaseConnectionCreate,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DatabaseConnectionResponse:
    """Register a target database with Fernet-encrypted connection details."""
    cleaned_name = payload.name.strip()
    existing = db.execute(
        select(DatabaseConnection).where(DatabaseConnection.name == cleaned_name)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Database connection '{cleaned_name}' already exists.",
        )

    try:
        detected_type = detect_database_type(payload.connection_url)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported or invalid database connection URL scheme.",
        ) from exc

    if detected_type != payload.database_type:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Connection URL scheme '{detected_type}' does not match database_type '{payload.database_type}'.",
        )

    encrypted_url = encrypt_connection_url(payload.connection_url)

    db_conn = DatabaseConnection(
        name=cleaned_name,
        description=payload.description,
        database_type=payload.database_type,
        encrypted_connection_url=encrypted_url,
        sensitive_tables=payload.sensitive_tables,
        is_active=True,
        created_by_user_id=admin.id,
    )
    db.add(db_conn)
    db.flush()

    db.add(
        AuditLog(
            event_type="DATABASE_CONNECTION_CREATED",
            actor_type="admin",
            user_id=admin.id,
            database_connection_id=db_conn.id,
            reason=f"Registered target database '{db_conn.name}'",
            details={
                "name": db_conn.name,
                "database_type": db_conn.database_type,
                "sensitive_tables": db_conn.sensitive_tables,
            },
            ip_address=_client_ip(request),
        )
    )
    db.commit()
    db.refresh(db_conn)

    return DatabaseConnectionResponse.model_validate(db_conn)


@router.post("/test", response_model=DatabaseConnectionTestResponse)
def test_database_connection(
    request: Request,
    payload: DatabaseConnectionTestRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DatabaseConnectionTestResponse:
    """Verify non-destructive connectivity to a registered or candidate database."""
    target_db_id = payload.database_connection_id
    target_url: str
    target_type: str

    if target_db_id is not None:
        record = db.execute(
            select(DatabaseConnection).where(DatabaseConnection.id == target_db_id)
        ).scalar_one_or_none()
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Database connection not found.",
            )
        target_url = decrypt_connection_url(record.encrypted_connection_url)
        target_type = record.database_type
    elif payload.connection_url:
        try:
            target_type = detect_database_type(payload.connection_url)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unsupported or invalid database connection URL scheme.",
            ) from exc
        if payload.database_type and payload.database_type != target_type:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Connection URL scheme does not match database_type.",
            )
        target_url = payload.connection_url
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either database_connection_id or connection_url.",
        )

    reachable = False
    tables_detected: List[str] = []
    message = "Connection failed."

    try:
        tables_detected = _probe_database_connectivity(target_url)
        reachable = True
        message = f"Connected successfully ({len(tables_detected)} tables detected)."
    except Exception:
        # Never expose raw connection strings, driver details, or stack traces
        reachable = False
        tables_detected = []
        message = "Unable to connect to the target database."

    db.add(
        AuditLog(
            event_type="DATABASE_CONNECTION_TESTED",
            actor_type="admin",
            user_id=admin.id,
            database_connection_id=target_db_id,
            reason="Tested target database connectivity",
            details={
                "database_type": target_type,
                "reachable": reachable,
                "table_count": len(tables_detected),
            },
            ip_address=_client_ip(request),
        )
    )
    db.commit()

    return DatabaseConnectionTestResponse(
        reachable=reachable,
        database_type=target_type,
        tables_detected=tables_detected,
        message=message,
    )


@router.delete("/{database_id}")
def delete_database_connection(
    database_id: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    """Remove a registered database connection metadata record (never touches target DB data)."""
    record = db.execute(
        select(DatabaseConnection).where(DatabaseConnection.id == database_id)
    ).scalar_one_or_none()
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Database connection not found.",
        )

    deleted_name = record.name
    deleted_type = record.database_type
    db.delete(record)
    db.flush()

    db.add(
        AuditLog(
            event_type="DATABASE_CONNECTION_DELETED",
            actor_type="admin",
            user_id=admin.id,
            database_connection_id=None,
            reason=f"Deleted database connection '{deleted_name}'",
            details={
                "deleted_id": database_id,
                "name": deleted_name,
                "database_type": deleted_type,
            },
            ip_address=_client_ip(request),
        )
    )
    db.commit()

    return {"message": f"Database connection '{deleted_name}' deleted."}
