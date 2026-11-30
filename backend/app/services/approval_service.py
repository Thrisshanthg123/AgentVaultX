"""Backend-enforced human-in-the-loop approval workflow service (`backend/app/services/approval_service.py`).

Security invariants enforced in the backend:
1. A `REQUIRE_APPROVAL` query NEVER executes until explicitly approved by an active admin `User`.
2. Every approval is single-use and cryptographically bound (SHA-256) to the exact SQL,
   normalized SQL, bound parameters, `agent_id`, and `database_connection_id`. Any modification
   invalidates the approval immediately and writes an `APPROVAL_TAMPER_DETECTED` audit row.
3. Pending approvals expire automatically after `APPROVAL_EXPIRY_MINUTES`; expired or rejected
   approvals can never run and record an `APPROVAL_EXPIRED` / `APPROVAL_REJECTED` audit row.
4. Approvals cannot be approved or rejected twice (`409 Conflict` + `APPROVAL_REUSE_BLOCKED` audit row).
5. An agent can NEVER approve or reject its own request (`403 Forbidden` + `SELF_APPROVAL_BLOCKED` audit row).
6. Post-approval execution runs strictly through Phase 6B `db_adapter.execute_parameterized_query`;
   execution errors never expose SQL text, credentials, or stack traces.
"""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from typing import Any, Dict, FrozenSet, Optional, Sequence, Set

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.config import get_settings
from app.models import (
    Agent,
    ApprovalRequest,
    AuditLog,
    DatabaseConnection,
    QueryRequest,
    User,
    utcnow,
)
from app.security.encryption import EncryptionError, decrypt_connection_url
from app.security.policy_engine import DECISION_ALLOW, DECISION_BLOCK
from app.security.sql_validator import ParamsType, validate_sql
from app.services.db_adapter import (
    DEFAULT_MAX_ROWS,
    DatabaseExecutionError,
    execute_parameterized_query,
)

APPROVAL_STATUS_PENDING = "PENDING"
APPROVAL_STATUS_APPROVED = "APPROVED"
APPROVAL_STATUS_REJECTED = "REJECTED"
APPROVAL_STATUS_EXPIRED = "EXPIRED"

VALID_APPROVAL_STATUSES: FrozenSet[str] = frozenset(
    {
        APPROVAL_STATUS_PENDING,
        APPROVAL_STATUS_APPROVED,
        APPROVAL_STATUS_REJECTED,
        APPROVAL_STATUS_EXPIRED,
    }
)


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_approval_binding_hash(
    *,
    raw_sql: str,
    normalized_sql: Optional[str],
    parameters: Dict[str, Any],
    agent_id: int,
    database_connection_id: int,
) -> str:
    """Compute a canonical SHA-256 digest binding an approval to exact SQL, params, agent, and DB."""
    canonical = json.dumps(
        {
            "agent_id": int(agent_id),
            "database_connection_id": int(database_connection_id),
            "normalized_sql": normalized_sql or "",
            "parameters": parameters or {},
            "raw_sql": raw_sql,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def reconstruct_bound_parameters(stored_parameters: Optional[Dict[str, Any]]) -> ParamsType:
    """Reconstruct positional or named bound parameters from `QueryRequest.parameters`."""
    if not stored_parameters:
        return None
    if "positional" in stored_parameters and isinstance(stored_parameters["positional"], list):
        return list(stored_parameters["positional"])
    if "named" in stored_parameters and isinstance(stored_parameters["named"], dict):
        return dict(stored_parameters["named"])
    return None


def resolve_approval_expiry(approval: ApprovalRequest) -> datetime:
    """Return UTC expiry timestamp for an `ApprovalRequest`."""
    explicit = _ensure_utc(approval.expires_at)
    if explicit is not None:
        return explicit
    created = _ensure_utc(approval.created_at) or utcnow()
    return created + timedelta(minutes=get_settings().APPROVAL_EXPIRY_MINUTES)


def expire_stale_approvals(
    db: Session,
    *,
    approval_id: Optional[int] = None,
    now: Optional[datetime] = None,
) -> int:
    """Mark any overdue `PENDING` approval requests as `EXPIRED` and write `APPROVAL_EXPIRED` audit rows."""
    reference_now = _ensure_utc(now) or utcnow()
    stmt = (
        select(ApprovalRequest)
        .options(selectinload(ApprovalRequest.query_request))
        .where(ApprovalRequest.status == APPROVAL_STATUS_PENDING)
    )
    if approval_id is not None:
        stmt = stmt.where(ApprovalRequest.id == approval_id)

    candidates = db.execute(stmt).scalars().all()
    expired_count = 0

    for approval in candidates:
        deadline = resolve_approval_expiry(approval)
        if approval.expires_at is None:
            approval.expires_at = deadline
        if deadline <= reference_now:
            approval.status = APPROVAL_STATUS_EXPIRED
            qr = approval.query_request
            if qr is not None and qr.execution_status == "PENDING_APPROVAL":
                qr.execution_status = "REJECTED"
                qr.error_message = "Approval request expired before administrator review."

            db.add(
                AuditLog(
                    event_type="APPROVAL_EXPIRED",
                    actor_type="system",
                    agent_id=approval.agent_id,
                    database_connection_id=approval.database_connection_id,
                    query_request_id=approval.query_request_id,
                    policy_id=approval.triggered_policy_id,
                    sql_statement=qr.normalized_sql if qr is not None else None,
                    decision=DECISION_BLOCK,
                    risk_score=approval.risk_score,
                    risk_category=approval.risk_category,
                    reason="Approval request expired before administrator review.",
                    details={
                        "approval_request_id": approval.id,
                        "expired_at": reference_now.isoformat(),
                    },
                )
            )
            expired_count += 1

    if expired_count > 0:
        db.commit()
    return expired_count


def _resolve_authorizer_tables(
    agent: Agent,
    validated_tables: Sequence[str],
    triggered_policy_tables: Optional[Sequence[str]],
) -> Set[str]:
    agent_tables = {
        t.strip().lower()
        for t in (agent.allowed_tables or [])
        if isinstance(t, str) and t.strip()
    }
    if agent_tables and "*" not in agent_tables:
        return agent_tables
    if triggered_policy_tables:
        pol_tables = {
            t.strip().lower()
            for t in triggered_policy_tables
            if isinstance(t, str) and t.strip()
        }
        if pol_tables and "*" not in pol_tables:
            return pol_tables | {t.strip().lower() for t in validated_tables if t}
    if "*" in agent_tables:
        return {"*"}
    return {t.strip().lower() for t in validated_tables if t}


def _verify_admin_reviewer(
    db: Session,
    *,
    reviewer: Any,
    approval: ApprovalRequest,
    ip_address: str,
) -> User:
    """Ensure the reviewer is an active human admin `User` (never an `Agent`)."""
    if isinstance(reviewer, Agent) or not isinstance(reviewer, User):
        actor_agent_id = reviewer.id if isinstance(reviewer, Agent) else approval.agent_id
        db.add(
            AuditLog(
                event_type="SELF_APPROVAL_BLOCKED",
                actor_type="agent",
                agent_id=actor_agent_id,
                database_connection_id=approval.database_connection_id,
                query_request_id=approval.query_request_id,
                policy_id=approval.triggered_policy_id,
                decision=DECISION_BLOCK,
                risk_score=approval.risk_score,
                risk_category=approval.risk_category,
                reason="Blocked attempt by non-admin or agent identity to review an approval request.",
                details={"approval_request_id": approval.id},
                ip_address=ip_address,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Agents cannot approve or reject approval requests.",
        )

    if not reviewer.is_active or reviewer.role != "admin":
        db.add(
            AuditLog(
                event_type="UNAUTHORIZED_APPROVAL_ATTEMPT",
                actor_type="admin",
                user_id=reviewer.id,
                agent_id=approval.agent_id,
                database_connection_id=approval.database_connection_id,
                query_request_id=approval.query_request_id,
                decision=DECISION_BLOCK,
                risk_score=approval.risk_score,
                risk_category=approval.risk_category,
                reason="Blocked approval review attempt by inactive or non-admin user.",
                details={"approval_request_id": approval.id},
                ip_address=ip_address,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required.",
        )

    return reviewer


def _load_approval_or_404(db: Session, approval_id: int) -> ApprovalRequest:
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
    return row


def execute_query_request_with_approval_guard(
    db: Session,
    query_request_id: int,
    *,
    ip_address: str = "unknown",
) -> None:
    """Backend execution guard refusing direct execution of any unapproved, expired, rejected, or already-used request."""
    expire_stale_approvals(db)
    qr = (
        db.execute(
            select(QueryRequest)
            .options(selectinload(QueryRequest.approval_request))
            .where(QueryRequest.id == query_request_id)
        )
        .scalars()
        .one_or_none()
    )
    if qr is None:
        raise HTTPException(status_code=404, detail="Query request not found.")

    approval = qr.approval_request
    reason = "Execution refused: query requires a valid, unused administrator approval."
    if approval is not None and approval.status == APPROVAL_STATUS_APPROVED and approval.executed_at is not None:
        reason = "Execution refused: single-use approval has already been consumed."
    elif approval is not None and approval.status in (APPROVAL_STATUS_REJECTED, APPROVAL_STATUS_EXPIRED):
        reason = f"Execution refused: approval request is {approval.status}."

    db.add(
        AuditLog(
            event_type="UNAPPROVED_EXECUTION_BLOCKED",
            actor_type="system",
            agent_id=qr.agent_id,
            database_connection_id=qr.database_connection_id,
            query_request_id=qr.id,
            policy_id=qr.triggered_policy_id,
            decision=DECISION_BLOCK,
            risk_score=qr.risk_score,
            risk_category=qr.risk_category,
            reason=reason,
            details={
                "approval_request_id": approval.id if approval is not None else None,
                "approval_status": approval.status if approval is not None else None,
            },
            ip_address=ip_address,
        )
    )
    db.commit()
    raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=reason)


def approve_approval_request(
    db: Session,
    *,
    approval_id: int,
    reviewer: Any,
    note: Optional[str] = None,
    expected_sql: Optional[str] = None,
    ip_address: str = "unknown",
) -> ApprovalRequest:
    """Approve a `PENDING`, unexpired, untampered `ApprovalRequest` and execute it ONCE via `db_adapter`."""
    expire_stale_approvals(db, approval_id=approval_id)
    approval = _load_approval_or_404(db, approval_id)
    admin_user = _verify_admin_reviewer(
        db,
        reviewer=reviewer,
        approval=approval,
        ip_address=ip_address,
    )

    if approval.status != APPROVAL_STATUS_PENDING or approval.executed_at is not None:
        reason = (
            f"Approval request is already {approval.status} and cannot be approved or executed again."
        )
        db.add(
            AuditLog(
                event_type="APPROVAL_REUSE_BLOCKED",
                actor_type="admin",
                user_id=admin_user.id,
                agent_id=approval.agent_id,
                database_connection_id=approval.database_connection_id,
                query_request_id=approval.query_request_id,
                policy_id=approval.triggered_policy_id,
                decision=DECISION_BLOCK,
                risk_score=approval.risk_score,
                risk_category=approval.risk_category,
                reason=reason,
                details={
                    "approval_request_id": approval.id,
                    "current_status": approval.status,
                },
                ip_address=ip_address,
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=reason)

    qr = approval.query_request
    if qr is None or qr.execution_status != "PENDING_APPROVAL":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Associated query request is not awaiting approval.",
        )

    # Verify optional caller-confirmed SQL preview matches bound raw_sql
    if expected_sql is not None and expected_sql.strip() != qr.raw_sql.strip():
        reason = "Approval invalidated: confirmed SQL does not match the pending query."
        db.add(
            AuditLog(
                event_type="APPROVAL_TAMPER_DETECTED",
                actor_type="admin",
                user_id=admin_user.id,
                agent_id=approval.agent_id,
                database_connection_id=approval.database_connection_id,
                query_request_id=qr.id,
                policy_id=approval.triggered_policy_id,
                decision=DECISION_BLOCK,
                risk_score=approval.risk_score,
                risk_category=approval.risk_category,
                reason=reason,
                details={"approval_request_id": approval.id, "cause": "expected_sql_mismatch"},
                ip_address=ip_address,
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=reason)

    # Verify cryptographic SHA-256 binding of SQL + params + agent_id + database_connection_id
    recomputed_hash = compute_approval_binding_hash(
        raw_sql=qr.raw_sql,
        normalized_sql=qr.normalized_sql,
        parameters=qr.parameters or {},
        agent_id=qr.agent_id,
        database_connection_id=qr.database_connection_id,
    )
    bound_params = reconstruct_bound_parameters(qr.parameters)
    target_db: Optional[DatabaseConnection] = approval.database_connection
    extra_sensitive = target_db.sensitive_tables if target_db and target_db.sensitive_tables else []
    revalidation = validate_sql(qr.raw_sql, bound_params, extra_sensitive_tables=extra_sensitive)

    hash_matches = bool(
        approval.sql_params_hash
        and hmac.compare_digest(approval.sql_params_hash, recomputed_hash)
    )
    normalized_matches = bool(
        revalidation.valid and revalidation.normalized_sql == qr.normalized_sql
    )

    if not hash_matches or not normalized_matches:
        approval.status = APPROVAL_STATUS_REJECTED
        approval.reviewed_by_user_id = admin_user.id
        approval.reviewed_at = utcnow()
        approval.review_comment = "Invalidated automatically: bound SQL or parameters changed."
        qr.execution_status = "REJECTED"
        qr.error_message = "Approval invalidated due to SQL or parameter hash mismatch."

        tamper_reason = (
            "Approval invalidated: SQL statement or bound parameters no longer match the bound hash."
        )
        db.add(
            AuditLog(
                event_type="APPROVAL_TAMPER_DETECTED",
                actor_type="admin",
                user_id=admin_user.id,
                agent_id=approval.agent_id,
                database_connection_id=approval.database_connection_id,
                query_request_id=qr.id,
                policy_id=approval.triggered_policy_id,
                decision=DECISION_BLOCK,
                risk_score=approval.risk_score,
                risk_category=approval.risk_category,
                reason=tamper_reason,
                details={
                    "approval_request_id": approval.id,
                    "hash_matched": hash_matches,
                    "revalidation_valid": revalidation.valid,
                },
                ip_address=ip_address,
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=tamper_reason)

    agent = approval.agent
    if agent is None or not agent.is_active or agent.revoked_at is not None:
        approval.status = APPROVAL_STATUS_REJECTED
        qr.execution_status = "REJECTED"
        reason = "Cannot execute approval: requesting agent is inactive or its API key was revoked."
        db.add(
            AuditLog(
                event_type="APPROVAL_EXECUTION_FAILED",
                actor_type="admin",
                user_id=admin_user.id,
                agent_id=approval.agent_id,
                database_connection_id=approval.database_connection_id,
                query_request_id=qr.id,
                policy_id=approval.triggered_policy_id,
                decision=DECISION_BLOCK,
                risk_score=approval.risk_score,
                risk_category=approval.risk_category,
                reason=reason,
                details={"approval_request_id": approval.id, "error_code": "AGENT_INACTIVE_OR_REVOKED"},
                ip_address=ip_address,
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=reason)

    if target_db is None or not target_db.is_active:
        approval.status = APPROVAL_STATUS_REJECTED
        qr.execution_status = "FAILED"
        reason = "Cannot execute approval: target database connection is unavailable or inactive."
        db.add(
            AuditLog(
                event_type="APPROVAL_EXECUTION_FAILED",
                actor_type="admin",
                user_id=admin_user.id,
                agent_id=approval.agent_id,
                database_connection_id=approval.database_connection_id,
                query_request_id=qr.id,
                policy_id=approval.triggered_policy_id,
                decision=DECISION_BLOCK,
                risk_score=approval.risk_score,
                risk_category=approval.risk_category,
                reason=reason,
                details={"approval_request_id": approval.id, "error_code": "DATABASE_UNAVAILABLE"},
                ip_address=ip_address,
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=reason)

    now = utcnow()
    cleaned_note = note.strip() if isinstance(note, str) and note.strip() else None

    # Consume single-use approval BEFORE execution so it can never run twice
    approval.status = APPROVAL_STATUS_APPROVED
    approval.reviewed_by_user_id = admin_user.id
    approval.review_comment = cleaned_note
    approval.reviewed_at = now

    operation_label = revalidation.operation_type or qr.operation_type
    exec_read_only = (agent.access_mode == "read_only") or (operation_label == "SELECT")
    exec_allowed_tables = _resolve_authorizer_tables(
        agent,
        revalidation.tables,
        approval.triggered_policy.target_tables
        if approval.triggered_policy is not None
        else None,
    )
    exec_denied_tables = {
        t.strip().lower()
        for t in (agent.denied_tables or [])
        if isinstance(t, str) and t.strip()
    }
    settings = get_settings()

    try:
        decrypted_url = decrypt_connection_url(target_db.encrypted_connection_url)
        exec_res = execute_parameterized_query(
            decrypted_url,
            qr.raw_sql,
            bound_params,
            allowed_operations={operation_label},
            allowed_tables=exec_allowed_tables,
            denied_tables=exec_denied_tables,
            read_only=exec_read_only,
            timeout_seconds=float(settings.SANDBOX_TIMEOUT_SECONDS),
            max_rows=DEFAULT_MAX_ROWS,
            database_type=target_db.database_type,
        )
    except EncryptionError:
        safe_code = "DATABASE_CREDENTIALS_ERROR"
        safe_msg = "Unable to access target database configuration."
        approval.executed_at = utcnow()
        approval.execution_result = {"error_code": safe_code, "message": safe_msg}
        qr.execution_status = "FAILED"
        qr.error_message = safe_msg
        db.add(
            AuditLog(
                event_type="APPROVAL_EXECUTION_FAILED",
                actor_type="admin",
                user_id=admin_user.id,
                agent_id=approval.agent_id,
                database_connection_id=target_db.id,
                query_request_id=qr.id,
                policy_id=approval.triggered_policy_id,
                sql_statement=qr.normalized_sql,
                decision=DECISION_ALLOW,
                risk_score=approval.risk_score,
                risk_category=approval.risk_category,
                reason=safe_msg,
                details={"approval_request_id": approval.id, "error_code": safe_code},
                ip_address=ip_address,
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=safe_msg) from None
    except DatabaseExecutionError as exc:
        approval.executed_at = utcnow()
        approval.execution_result = {"error_code": exc.code, "message": exc.message}
        qr.execution_status = "FAILED"
        qr.error_message = exc.message
        db.add(
            AuditLog(
                event_type="APPROVAL_EXECUTION_FAILED",
                actor_type="admin",
                user_id=admin_user.id,
                agent_id=approval.agent_id,
                database_connection_id=target_db.id,
                query_request_id=qr.id,
                policy_id=approval.triggered_policy_id,
                sql_statement=qr.normalized_sql,
                decision=DECISION_ALLOW,
                risk_score=approval.risk_score,
                risk_category=approval.risk_category,
                reason=exc.message,
                details={"approval_request_id": approval.id, "error_code": exc.code},
                ip_address=ip_address,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=exc.message,
        ) from None

    executed_ts = utcnow()
    approval.executed_at = executed_ts
    approval.execution_result = {
        "rows_affected": exec_res.rows_affected,
        "rows_returned": len(exec_res.rows),
        "columns": exec_res.columns,
        "rows_preview": exec_res.rows[:20],
        "truncated": exec_res.truncated,
        "duration_ms": exec_res.duration_ms,
    }
    qr.execution_status = "EXECUTED"
    qr.executed_at = executed_ts
    qr.rows_affected = exec_res.rows_affected
    qr.result_preview = exec_res.rows[:20]

    db.add(
        AuditLog(
            event_type="APPROVAL_APPROVED",
            actor_type="admin",
            user_id=admin_user.id,
            agent_id=approval.agent_id,
            database_connection_id=target_db.id,
            query_request_id=qr.id,
            policy_id=approval.triggered_policy_id,
            sql_statement=qr.normalized_sql,
            decision=DECISION_ALLOW,
            risk_score=approval.risk_score,
            risk_category=approval.risk_category,
            reason=cleaned_note or "Approved by administrator and executed.",
            details={
                "approval_request_id": approval.id,
                "review_comment": cleaned_note,
                "rows_affected": exec_res.rows_affected,
                "rows_returned": len(exec_res.rows),
                "duration_ms": exec_res.duration_ms,
            },
            ip_address=ip_address,
        )
    )
    db.commit()
    return _load_approval_or_404(db, approval.id)


def reject_approval_request(
    db: Session,
    *,
    approval_id: int,
    reviewer: Any,
    note: Optional[str] = None,
    expected_sql: Optional[str] = None,
    ip_address: str = "unknown",
) -> ApprovalRequest:
    """Reject a `PENDING`, unexpired `ApprovalRequest` without executing and record an audit row."""
    expire_stale_approvals(db, approval_id=approval_id)
    approval = _load_approval_or_404(db, approval_id)
    admin_user = _verify_admin_reviewer(
        db,
        reviewer=reviewer,
        approval=approval,
        ip_address=ip_address,
    )

    if approval.status != APPROVAL_STATUS_PENDING:
        reason = (
            f"Approval request is already {approval.status} and cannot be rejected or modified."
        )
        db.add(
            AuditLog(
                event_type="APPROVAL_REUSE_BLOCKED",
                actor_type="admin",
                user_id=admin_user.id,
                agent_id=approval.agent_id,
                database_connection_id=approval.database_connection_id,
                query_request_id=approval.query_request_id,
                policy_id=approval.triggered_policy_id,
                decision=DECISION_BLOCK,
                risk_score=approval.risk_score,
                risk_category=approval.risk_category,
                reason=reason,
                details={
                    "approval_request_id": approval.id,
                    "current_status": approval.status,
                },
                ip_address=ip_address,
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=reason)

    qr = approval.query_request
    if expected_sql is not None and qr is not None and expected_sql.strip() != qr.raw_sql.strip():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Confirmed SQL does not match the pending query.",
        )

    now = utcnow()
    cleaned_note = note.strip() if isinstance(note, str) and note.strip() else None

    approval.status = APPROVAL_STATUS_REJECTED
    approval.reviewed_by_user_id = admin_user.id
    approval.review_comment = cleaned_note
    approval.reviewed_at = now

    if qr is not None:
        qr.execution_status = "REJECTED"

    db.add(
        AuditLog(
            event_type="APPROVAL_REJECTED",
            actor_type="admin",
            user_id=admin_user.id,
            agent_id=approval.agent_id,
            database_connection_id=approval.database_connection_id,
            query_request_id=approval.query_request_id,
            policy_id=approval.triggered_policy_id,
            sql_statement=qr.normalized_sql if qr is not None else None,
            decision=DECISION_BLOCK,
            risk_score=approval.risk_score,
            risk_category=approval.risk_category,
            reason=cleaned_note or "Rejected by administrator.",
            details={
                "approval_request_id": approval.id,
                "review_comment": cleaned_note,
            },
            ip_address=ip_address,
        )
    )
    db.commit()
    return _load_approval_or_404(db, approval.id)
