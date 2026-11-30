"""End-to-end agent query evaluation, policy/risk gating, execution, and audit service."""

from collections.abc import Mapping, Sequence
from datetime import timedelta
import re
from typing import Any, Dict, Optional, Set, Tuple

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import (
    Agent,
    ApprovalRequest,
    AuditLog,
    DatabaseConnection,
    QueryRequest,
    utcnow,
)
from app.schemas.query import QueryEvaluateRequest, QueryEvaluateResponse, TriggeredRiskRuleSchema
from app.security.encryption import EncryptionError, decrypt_connection_url
from app.security.policy_engine import (
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_REQUIRE_APPROVAL,
    evaluate_agent_query_policy,
)
from app.security.risk_engine import assess_risk
from app.security.sql_validator import ParamsType, validate_sql
from app.services.approval_service import compute_approval_binding_hash
from app.services.db_adapter import (
    DEFAULT_MAX_ROWS,
    DatabaseExecutionError,
    execute_parameterized_query,
)

_SECRET_SCRUB_PATTERNS = (
    re.compile(r"\bavx_[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{8,}\b"),
    re.compile(r"(?i)\b(?:sqlite|postgres(?:ql)?):\/\/\S+"),
)


def scrub_potential_secrets(text: Optional[str], *, max_len: int = 8192) -> Optional[str]:
    """Scrub accidental API key, Bearer token, or DB connection URL substrings from logged SQL."""
    if text is None:
        return None
    cleaned = text[:max_len]
    for pattern in _SECRET_SCRUB_PATTERNS:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    return cleaned


def _to_json_safe_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        if isinstance(value, str):
            return scrub_potential_secrets(value, max_len=512)
        return value
    if isinstance(value, float):
        return value if value == value and value not in (float("inf"), float("-inf")) else str(value)
    if isinstance(value, (bytes, bytearray)):
        return f"<bytes:{len(value)}>"
    return str(type(value).__name__)


def serialize_query_parameters(params: ParamsType) -> Dict[str, Any]:
    """Convert positional or named query parameters into a safe JSON-serializable dictionary."""
    if params is None:
        return {}
    if isinstance(params, Mapping):
        return {
            "named": {str(k)[:128]: _to_json_safe_value(v) for k, v in params.items()}
        }
    if isinstance(params, Sequence) and not isinstance(params, (str, bytes, bytearray)):
        return {"positional": [_to_json_safe_value(item) for item in params]}
    return {}


def _resolve_authorizer_allowed_tables(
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


def evaluate_and_process_agent_query(
    db: Session,
    *,
    agent: Agent,
    payload: QueryEvaluateRequest,
    ip_address: str = "unknown",
) -> Tuple[int, QueryEvaluateResponse]:
    """Run validator -> policy engine -> risk engine -> audit/persistence -> gated execution."""
    settings = get_settings()
    resolved_db_id = (
        payload.database_connection_id
        if payload.database_connection_id is not None
        else agent.database_connection_id
    )

    target_db: Optional[DatabaseConnection] = None
    if resolved_db_id is not None:
        target_db = db.execute(
            select(DatabaseConnection).where(DatabaseConnection.id == resolved_db_id)
        ).scalar_one_or_none()

    if target_db is None:
        reason = "Access denied: target database connection does not exist or is not configured."
        db.add(
            AuditLog(
                event_type="QUERY_BLOCKED",
                actor_type="agent",
                agent_id=agent.id,
                database_connection_id=None,
                decision=DECISION_BLOCK,
                risk_score=50,
                risk_category="HIGH",
                reason=reason,
                details={"requested_database_connection_id": resolved_db_id},
                ip_address=ip_address,
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target database connection not found.",
        )

    extra_sensitive = target_db.sensitive_tables or []

    # 1. Static AST SQL Validator
    validation = validate_sql(
        payload.sql,
        payload.params,
        extra_sensitive_tables=extra_sensitive,
    )

    # 2. Default-Deny Policy Engine
    policy_eval = evaluate_agent_query_policy(
        db,
        agent=agent,
        validation_result=validation,
        target_database=target_db,
        params=payload.params,
    )

    # 3. Transparent Rule-Based Risk Engine
    risk_eval = assess_risk(
        validation,
        extra_sensitive_tables=extra_sensitive,
    )

    safe_raw_sql = scrub_potential_secrets(payload.sql, max_len=settings.SQL_MAX_LENGTH) or ""
    safe_normalized_sql = scrub_potential_secrets(
        validation.normalized_sql, max_len=settings.SQL_MAX_LENGTH
    )
    # Only store normalized placeholder SQL in audit_logs when valid so literal values never leak
    audit_sql = safe_normalized_sql if validation.valid else None

    operation_label = validation.operation_type or "INVALID"
    rule_schemas = [
        TriggeredRiskRuleSchema(
            name=rule.name,
            points=rule.points,
            description=rule.description,
        )
        for rule in risk_eval.triggered_rules
    ]
    rule_names = [rule.name for rule in risk_eval.triggered_rules]

    # 4. Create QueryRequest record before execution
    query_req = QueryRequest(
        agent_id=agent.id,
        database_connection_id=target_db.id,
        raw_sql=safe_raw_sql,
        normalized_sql=safe_normalized_sql,
        operation_type=operation_label,
        tables_accessed=list(validation.tables),
        touches_sensitive_table=bool(validation.touches_sensitive_tables),
        parameters=serialize_query_parameters(payload.params),
        decision=policy_eval.decision,
        triggered_policy_id=policy_eval.triggered_policy_id,
        decision_reason=policy_eval.reason,
        risk_score=risk_eval.score,
        risk_category=risk_eval.category,
        risk_rules_triggered=rule_names,
        risk_explanation=risk_eval.explanation,
        execution_status="NOT_EXECUTED",
    )
    db.add(query_req)
    db.flush()

    # -----------------------------------------------------------------------
    # Decision Branch A: BLOCK -> Refuse without touching target DB
    # -----------------------------------------------------------------------
    if policy_eval.decision == DECISION_BLOCK:
        db.add(
            AuditLog(
                event_type="QUERY_BLOCKED",
                actor_type="agent",
                agent_id=agent.id,
                database_connection_id=target_db.id,
                query_request_id=query_req.id,
                policy_id=policy_eval.triggered_policy_id,
                sql_statement=audit_sql,
                decision=DECISION_BLOCK,
                risk_score=risk_eval.score,
                risk_category=risk_eval.category,
                reason=policy_eval.reason,
                details={
                    "operation_type": operation_label,
                    "tables_accessed": list(validation.tables),
                    "reason_code": policy_eval.reason_code,
                    "validation_rejection_code": validation.rejection_code,
                    "sql_hash": validation.sql_hash,
                    "risk_rules_triggered": rule_names,
                },
                ip_address=ip_address,
            )
        )
        db.commit()
        db.refresh(query_req)

        return (
            status.HTTP_403_FORBIDDEN,
            QueryEvaluateResponse(
                query_request_id=query_req.id,
                agent_id=agent.id,
                agent_name=agent.name,
                database_connection_id=target_db.id,
                operation_type=operation_label,
                tables_accessed=list(validation.tables),
                touches_sensitive_table=bool(validation.touches_sensitive_tables),
                decision=DECISION_BLOCK,
                triggered_policy_id=policy_eval.triggered_policy_id,
                triggered_policy_name=policy_eval.triggered_policy_name,
                reason=policy_eval.reason,
                detail=policy_eval.reason,
                risk_score=risk_eval.score,
                risk_category=risk_eval.category,
                risk_rules_triggered=rule_schemas,
                risk_explanation=risk_eval.explanation,
                execution_status="NOT_EXECUTED",
                executed=False,
                created_at=query_req.created_at,
            ),
        )

    # -----------------------------------------------------------------------
    # Decision Branch B: REQUIRE_APPROVAL -> Queue ApprovalRequest, do NOT execute
    # -----------------------------------------------------------------------
    if policy_eval.decision == DECISION_REQUIRE_APPROVAL:
        query_req.execution_status = "PENDING_APPROVAL"
        created_now = utcnow()
        expiry_ts = created_now + timedelta(minutes=settings.APPROVAL_EXPIRY_MINUTES)
        binding_hash = compute_approval_binding_hash(
            raw_sql=query_req.raw_sql,
            normalized_sql=query_req.normalized_sql,
            parameters=query_req.parameters or {},
            agent_id=agent.id,
            database_connection_id=target_db.id,
        )
        approval = ApprovalRequest(
            query_request_id=query_req.id,
            agent_id=agent.id,
            database_connection_id=target_db.id,
            triggered_policy_id=policy_eval.triggered_policy_id,
            status="PENDING",
            risk_score=risk_eval.score,
            risk_category=risk_eval.category,
            reason=policy_eval.reason,
            sql_params_hash=binding_hash,
            expires_at=expiry_ts,
        )
        db.add(approval)
        db.flush()

        db.add(
            AuditLog(
                event_type="QUERY_APPROVAL_REQUIRED",
                actor_type="agent",
                agent_id=agent.id,
                database_connection_id=target_db.id,
                query_request_id=query_req.id,
                policy_id=policy_eval.triggered_policy_id,
                sql_statement=audit_sql,
                decision=DECISION_REQUIRE_APPROVAL,
                risk_score=risk_eval.score,
                risk_category=risk_eval.category,
                reason=policy_eval.reason,
                details={
                    "approval_request_id": approval.id,
                    "expires_at": expiry_ts.isoformat(),
                    "sql_params_hash": binding_hash,
                    "operation_type": operation_label,
                    "tables_accessed": list(validation.tables),
                    "reason_code": policy_eval.reason_code,
                    "risk_rules_triggered": rule_names,
                },
                ip_address=ip_address,
            )
        )
        db.commit()
        db.refresh(query_req)
        db.refresh(approval)

        return (
            status.HTTP_202_ACCEPTED,
            QueryEvaluateResponse(
                query_request_id=query_req.id,
                agent_id=agent.id,
                agent_name=agent.name,
                database_connection_id=target_db.id,
                operation_type=operation_label,
                tables_accessed=list(validation.tables),
                touches_sensitive_table=bool(validation.touches_sensitive_tables),
                decision=DECISION_REQUIRE_APPROVAL,
                triggered_policy_id=policy_eval.triggered_policy_id,
                triggered_policy_name=policy_eval.triggered_policy_name,
                reason=policy_eval.reason,
                detail=policy_eval.reason,
                risk_score=risk_eval.score,
                risk_category=risk_eval.category,
                risk_rules_triggered=rule_schemas,
                risk_explanation=risk_eval.explanation,
                execution_status="PENDING_APPROVAL",
                executed=False,
                approval_request_id=approval.id,
                approval_status=approval.status,
                approval_expires_at=approval.expires_at,
                created_at=query_req.created_at,
            ),
        )

    # -----------------------------------------------------------------------
    # Decision Branch C: ALLOW -> Execute via hardened db_adapter
    # -----------------------------------------------------------------------
    assert policy_eval.decision == DECISION_ALLOW
    resolved_max_rows = (
        payload.max_rows if payload.max_rows is not None else DEFAULT_MAX_ROWS
    )
    exec_read_only = (agent.access_mode == "read_only") or (operation_label == "SELECT")
    exec_allowed_tables = _resolve_authorizer_allowed_tables(
        agent,
        validation.tables,
        policy_eval.triggered_policy.target_tables
        if policy_eval.triggered_policy is not None
        else None,
    )
    exec_denied_tables = {
        t.strip().lower()
        for t in (agent.denied_tables or [])
        if isinstance(t, str) and t.strip()
    }

    try:
        decrypted_url = decrypt_connection_url(target_db.encrypted_connection_url)
        exec_result = execute_parameterized_query(
            decrypted_url,
            payload.sql,
            payload.params,
            allowed_operations={operation_label},
            allowed_tables=exec_allowed_tables,
            denied_tables=exec_denied_tables,
            read_only=exec_read_only,
            timeout_seconds=float(settings.SANDBOX_TIMEOUT_SECONDS),
            max_rows=resolved_max_rows,
            database_type=target_db.database_type,
        )
    except EncryptionError:
        err_code = "DATABASE_CREDENTIALS_ERROR"
        err_msg = "Unable to access target database configuration."
        query_req.execution_status = "FAILED"
        query_req.error_message = err_msg
        db.add(
            AuditLog(
                event_type="QUERY_EXECUTION_FAILED",
                actor_type="agent",
                agent_id=agent.id,
                database_connection_id=target_db.id,
                query_request_id=query_req.id,
                policy_id=policy_eval.triggered_policy_id,
                sql_statement=audit_sql,
                decision=DECISION_ALLOW,
                risk_score=risk_eval.score,
                risk_category=risk_eval.category,
                reason=err_msg,
                details={
                    "operation_type": operation_label,
                    "tables_accessed": list(validation.tables),
                    "error_code": err_code,
                },
                ip_address=ip_address,
            )
        )
        db.commit()
        db.refresh(query_req)
        return (
            status.HTTP_400_BAD_REQUEST,
            QueryEvaluateResponse(
                query_request_id=query_req.id,
                agent_id=agent.id,
                agent_name=agent.name,
                database_connection_id=target_db.id,
                operation_type=operation_label,
                tables_accessed=list(validation.tables),
                touches_sensitive_table=bool(validation.touches_sensitive_tables),
                decision=DECISION_ALLOW,
                triggered_policy_id=policy_eval.triggered_policy_id,
                triggered_policy_name=policy_eval.triggered_policy_name,
                reason=policy_eval.reason,
                detail=err_msg,
                risk_score=risk_eval.score,
                risk_category=risk_eval.category,
                risk_rules_triggered=rule_schemas,
                risk_explanation=risk_eval.explanation,
                execution_status="FAILED",
                executed=False,
                error_code=err_code,
                created_at=query_req.created_at,
            ),
        )
    except DatabaseExecutionError as exc:
        query_req.execution_status = "FAILED"
        query_req.error_message = exc.message
        db.add(
            AuditLog(
                event_type="QUERY_EXECUTION_FAILED",
                actor_type="agent",
                agent_id=agent.id,
                database_connection_id=target_db.id,
                query_request_id=query_req.id,
                policy_id=policy_eval.triggered_policy_id,
                sql_statement=audit_sql,
                decision=DECISION_ALLOW,
                risk_score=risk_eval.score,
                risk_category=risk_eval.category,
                reason=exc.message,
                details={
                    "operation_type": operation_label,
                    "tables_accessed": list(validation.tables),
                    "error_code": exc.code,
                },
                ip_address=ip_address,
            )
        )
        db.commit()
        db.refresh(query_req)
        return (
            status.HTTP_400_BAD_REQUEST,
            QueryEvaluateResponse(
                query_request_id=query_req.id,
                agent_id=agent.id,
                agent_name=agent.name,
                database_connection_id=target_db.id,
                operation_type=operation_label,
                tables_accessed=list(validation.tables),
                touches_sensitive_table=bool(validation.touches_sensitive_tables),
                decision=DECISION_ALLOW,
                triggered_policy_id=policy_eval.triggered_policy_id,
                triggered_policy_name=policy_eval.triggered_policy_name,
                reason=policy_eval.reason,
                detail=exc.message,
                risk_score=risk_eval.score,
                risk_category=risk_eval.category,
                risk_rules_triggered=rule_schemas,
                risk_explanation=risk_eval.explanation,
                execution_status="FAILED",
                executed=False,
                error_code=exc.code,
                created_at=query_req.created_at,
            ),
        )

    query_req.execution_status = "EXECUTED"
    query_req.executed_at = utcnow()
    query_req.rows_affected = exec_result.rows_affected
    query_req.result_preview = exec_result.rows[:20]

    db.add(
        AuditLog(
            event_type="QUERY_EXECUTED",
            actor_type="agent",
            agent_id=agent.id,
            database_connection_id=target_db.id,
            query_request_id=query_req.id,
            policy_id=policy_eval.triggered_policy_id,
            sql_statement=audit_sql,
            decision=DECISION_ALLOW,
            risk_score=risk_eval.score,
            risk_category=risk_eval.category,
            reason=policy_eval.reason,
            details={
                "operation_type": operation_label,
                "tables_accessed": list(validation.tables),
                "rows_returned": len(exec_result.rows),
                "rows_affected": exec_result.rows_affected,
                "truncated": exec_result.truncated,
                "duration_ms": exec_result.duration_ms,
                "risk_rules_triggered": rule_names,
            },
            ip_address=ip_address,
        )
    )
    db.commit()
    db.refresh(query_req)

    return (
        status.HTTP_200_OK,
        QueryEvaluateResponse(
            query_request_id=query_req.id,
            agent_id=agent.id,
            agent_name=agent.name,
            database_connection_id=target_db.id,
            operation_type=operation_label,
            tables_accessed=list(validation.tables),
            touches_sensitive_table=bool(validation.touches_sensitive_tables),
            decision=DECISION_ALLOW,
            triggered_policy_id=policy_eval.triggered_policy_id,
            triggered_policy_name=policy_eval.triggered_policy_name,
            reason=policy_eval.reason,
            detail=policy_eval.reason,
            risk_score=risk_eval.score,
            risk_category=risk_eval.category,
            risk_rules_triggered=rule_schemas,
            risk_explanation=risk_eval.explanation,
            execution_status="EXECUTED",
            executed=True,
            columns=exec_result.columns,
            rows=exec_result.rows,
            rows_affected=exec_result.rows_affected,
            truncated=exec_result.truncated,
            duration_ms=exec_result.duration_ms,
            created_at=query_req.created_at,
            executed_at=query_req.executed_at,
        ),
    )
