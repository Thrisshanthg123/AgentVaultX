"""Isolated SQLite backup sandbox simulation service (`backend/app/services/sandbox_service.py`).

Security guarantees:
- Validates `SANDBOX_TEMP_DIR` strictly against path traversal (`..`), null bytes, UNC shares,
  symlinks, and directory escape outside `BACKEND_DIR` or system temp root.
- Copies the target/demo SQLite database via Python's `sqlite3` `Connection.backup()` API using a
  read-only URI connection (`?mode=ro`) on the source database so the real demo DB is never
  written to or modified by a single byte.
- Runs inside an explicit `BEGIN` transaction on the temporary backup copy, captures `before_state`
  and `after_state`, enforces `PRAGMA foreign_keys = ON`, installs the C-level `set_authorizer`
  from `db_adapter.py`, enforces `set_progress_handler` timeout and `fetchmany` row limit, and
  unconditionally executes `ROLLBACK`.
- Always deletes the temporary backup file (and any `-wal` / `-shm` / `-journal` sidecars) inside
  a `finally` block, even when timeouts, authorizer denials, or runtime errors occur.
- Labels every result `SIMULATED` (`executed=False`, never `EXECUTED`), persists a `SandboxSession`
  row plus an `AuditLog` entry, and never leaks SQL text, credentials, paths, or stack traces in errors.
"""

from collections.abc import Sequence
from datetime import date, datetime
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import BACKEND_DIR, get_settings
from app.domain_config import SENSITIVE_TABLES
from app.models import (
    Agent,
    AuditLog,
    DatabaseConnection,
    Policy,
    SandboxSession,
    User,
)
from app.schemas.query import TriggeredRiskRuleSchema
from app.schemas.sandbox import SandboxSessionResponse, SandboxSimulateRequest
from app.security.encryption import EncryptionError, decrypt_connection_url
from app.security.policy_engine import (
    DECISION_BLOCK,
    PolicyEvaluationResult,
    evaluate_agent_query_policy,
    evaluate_policy,
)
from app.security.risk_engine import assess_risk
from app.security.sql_validator import SQLValidationResult, validate_sql
from app.services.db_adapter import (
    DEFAULT_MAX_ROWS,
    AuthorizerDeniedError,
    DatabaseExecutionError,
    ExecutionPolicyContext,
    IntegrityConstraintError,
    PROGRESS_HANDLER_STEP_INTERVAL,
    ParameterBindingError,
    QueryTimeoutError,
    ReadOnlyViolationError,
    _build_sqlite_authorizer,
    _prepare_bound_params,
    _resolve_sqlite_target,
)
from app.services.query_pipeline import scrub_potential_secrets
from app.utils.db_adapter import detect_database_type

SNAPSHOT_SAMPLE_ROW_LIMIT = 20
_SAFE_TABLE_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]{0,63}$")


class SandboxConfigurationError(Exception):
    """Raised when `SANDBOX_TEMP_DIR` or target database configuration is invalid or unsafe."""

    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(message)


def resolve_and_validate_sandbox_dir(raw_dir: Optional[str] = None) -> Path:
    """Validate `SANDBOX_TEMP_DIR` against path traversal, symlinks, and directory escape."""
    raw_value = raw_dir if raw_dir is not None else get_settings().SANDBOX_TEMP_DIR
    if not isinstance(raw_value, str):
        raise SandboxConfigurationError("Invalid sandbox temporary directory configuration.")

    cleaned = raw_value.strip()
    if not cleaned or "\x00" in cleaned:
        raise SandboxConfigurationError("Sandbox temporary directory must not be empty.")

    if cleaned.startswith("\\\\") or cleaned.startswith("//"):
        raise SandboxConfigurationError("Network share paths are forbidden for sandbox directory.")

    parts = [seg for seg in re.split(r"[\\/]+", cleaned) if seg]
    if any(seg == ".." for seg in parts):
        raise SandboxConfigurationError("Path traversal ('..') is forbidden in SANDBOX_TEMP_DIR.")

    backend_root = BACKEND_DIR.resolve()
    system_temp_root = Path(tempfile.gettempdir()).resolve()

    raw_path = Path(cleaned)
    if raw_path.is_Absolute() if hasattr(raw_path, "is_Absolute") else raw_path.is_absolute():
        if raw_path.exists() and raw_path.is_symlink():
            raise SandboxConfigurationError("Symlinked sandbox directories are forbidden.")
        resolved = raw_path.resolve()
        inside_backend = resolved.is_relative_to(backend_root) and resolved != backend_root
        inside_temp = (
            resolved.is_relative_to(system_temp_root) and resolved != system_temp_root
        )
        if not (inside_backend or inside_temp):
            raise SandboxConfigurationError(
                "Absolute SANDBOX_TEMP_DIR must reside inside the backend directory or system temp directory."
            )
    else:
        unexpanded = BACKEND_DIR / raw_path
        if unexpanded.exists() and unexpanded.is_symlink():
            raise SandboxConfigurationError("Symlinked sandbox directories are forbidden.")
        resolved = unexpanded.resolve()
        if not resolved.is_relative_to(backend_root) or resolved == backend_root:
            raise SandboxConfigurationError(
                "Relative SANDBOX_TEMP_DIR must resolve strictly inside the backend directory."
            )

    resolved.mkdir(parents=True, exist_ok=True)
    if resolved.is_symlink():
        raise SandboxConfigurationError("Symlinked sandbox directories are forbidden.")

    return resolved


def _json_safe_cell(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if value == value and value not in (float("inf"), float("-inf")) else str(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<bytes:{len(value)}>"
    return str(value)


def _list_existing_main_tables(conn: sqlite3.Connection) -> Set[str]:
    cur = conn.cursor()
    try:
        rows = cur.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        return {str(r[0]).strip().lower() for r in rows if r and r[0]}
    finally:
        cur.close()


def _capture_table_states(
    conn: sqlite3.Connection,
    candidate_tables: Sequence[str],
    *,
    sample_limit: int = SNAPSHOT_SAMPLE_ROW_LIMIT,
) -> Dict[str, Any]:
    """Snapshot `row_count` and `sample_rows` for each target table present in the backup DB."""
    existing_tables = _list_existing_main_tables(conn)
    state: Dict[str, Any] = {}
    cur = conn.cursor()
    try:
        for raw_tbl in candidate_tables:
            tbl = (raw_tbl or "").strip().lower()
            if not tbl or tbl not in existing_tables or not _SAFE_TABLE_IDENT_RE.fullmatch(tbl):
                continue
            count_row = cur.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()
            row_count = int(count_row[0]) if count_row is not None else 0

            sample_cur = cur.execute(
                f'SELECT * FROM "{tbl}" ORDER BY rowid ASC LIMIT ?',
                (int(sample_limit),),
            )
            cols = [col[0] for col in (sample_cur.description or ())]
            tuples = sample_cur.fetchall()
            sample_rows = [
                {col: _json_safe_cell(val) for col, val in zip(cols, tup)}
                for tup in tuples
            ]
            state[tbl] = {
                "row_count": row_count,
                "sample_rows": sample_rows,
            }
    finally:
        cur.close()
    return state


def _cleanup_sandbox_temp_files(temp_db_path: Optional[Path]) -> None:
    """Unconditionally remove temporary SQLite backup file and any journal/WAL sidecars."""
    if temp_db_path is None:
        return
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = Path(f"{temp_db_path}{suffix}")
        try:
            if candidate.exists() or candidate.is_symlink():
                candidate.unlink(missing_ok=True)
        except OSError:
            pass


def _backup_sqlite_database(source_db_path: Path, dest_db_path: Path) -> None:
    """Copy `source_db_path` into `dest_db_path` using SQLite's online `backup()` API in read-only mode."""
    source_uri = f"{source_db_path.resolve().as_uri()}?mode=ro"
    source_conn: Optional[sqlite3.Connection] = None
    dest_conn: Optional[sqlite3.Connection] = None
    try:
        source_conn = sqlite3.connect(source_uri, uri=True, timeout=5.0)
        dest_conn = sqlite3.connect(str(dest_db_path), timeout=5.0)
        source_conn.backup(dest_conn)
    finally:
        if dest_conn is not None:
            try:
                dest_conn.close()
            except Exception:
                pass
        if source_conn is not None:
            try:
                source_conn.close()
            except Exception:
                pass


def _evaluate_sandbox_policy(
    db: Session,
    *,
    agent: Optional[Agent],
    validation: SQLValidationResult,
    target_db: Optional[DatabaseConnection],
    params: Any,
) -> PolicyEvaluationResult:
    """Evaluate policy decision for either a selected Agent or an unattributed admin dry-run."""
    if agent is not None and target_db is not None:
        return evaluate_agent_query_policy(
            db,
            agent=agent,
            validation_result=validation,
            target_database=target_db,
            params=params,
        )

    # When no agent is specified, synthesize a transient read/write inspection identity
    # ONLY for policy rule evaluation against global policies (default-deny still applies).
    if not validation.valid or not validation.operation_type:
        safe_msg = validation.rejection_message or "SQL query failed validation."
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason=f"Access denied: {safe_msg}",
            reason_code="INVALID_SQL",
        )

    transient_db = target_db or DatabaseConnection(
        id=0,
        name="demo-database",
        database_type="sqlite",
        encrypted_connection_url="",
        sensitive_tables=list(SENSITIVE_TABLES),
        is_active=True,
    )
    transient_agent = Agent(
        id=0,
        name="sandbox-inspector",
        api_key_prefix="avx_sbx0",
        api_key_hash="sandbox",
        access_mode="read_write",
        allowed_tables=list(validation.tables) if validation.tables else ["*"],
        denied_tables=[],
        database_connection_id=transient_db.id,
        is_active=True,
        revoked_at=None,
    )
    global_policies = (
        db.execute(
            select(Policy).where(Policy.is_active.is_(True), Policy.agent_id.is_(None))
        )
        .scalars()
        .all()
    )
    return evaluate_policy(
        agent=transient_agent,
        validation_result=validation,
        target_database=transient_db,
        policies=global_policies,
        params=params,
    )


def _resolve_target_source_sqlite_path(
    db: Session,
    *,
    agent: Optional[Agent],
    requested_db_id: Optional[int],
) -> Tuple[Optional[DatabaseConnection], Path]:
    """Resolve the registered SQLite target DB or fall back to `DEMO_DATABASE_URL`."""
    settings = get_settings()
    resolved_db_id = (
        requested_db_id
        if requested_db_id is not None
        else (agent.database_connection_id if agent is not None else None)
    )

    target_db: Optional[DatabaseConnection] = None
    if resolved_db_id is not None:
        target_db = db.execute(
            select(DatabaseConnection).where(DatabaseConnection.id == resolved_db_id)
        ).scalar_one_or_none()
        if target_db is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Target database connection not found.",
            )
    else:
        target_db = (
            db.execute(
                select(DatabaseConnection)
                .where(DatabaseConnection.is_active.is_(True))
                .order_by(DatabaseConnection.id.asc())
            )
            .scalars()
            .first()
        )

    if target_db is not None:
        if target_db.database_type != "sqlite":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Isolated file-backup sandbox currently supports SQLite target databases only.",
            )
        try:
            conn_url = decrypt_connection_url(target_db.encrypted_connection_url)
        except EncryptionError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unable to access target database configuration.",
            ) from exc
    else:
        conn_url = settings.DEMO_DATABASE_URL
        if detect_database_type(conn_url) != "sqlite":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Isolated file-backup sandbox currently supports SQLite target databases only.",
            )

    try:
        sqlite_target = _resolve_sqlite_target(conn_url)
    except DatabaseExecutionError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=exc.message,
        ) from exc

    if sqlite_target == ":memory:":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Sandbox simulation requires a file-backed SQLite database.",
        )

    source_path = Path(sqlite_target).resolve()

    # Guardrail: never allow the metadata database itself to be targeted as a sandbox DB
    try:
        meta_target = _resolve_sqlite_target(settings.DATABASE_URL)
        if meta_target != ":memory:" and Path(meta_target).resolve() == source_path:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Refusing to run sandbox queries against the AgentVaultX metadata database.",
            )
    except DatabaseExecutionError:
        pass

    return target_db, source_path


def serialize_sandbox_session(
    session_row: SandboxSession,
    *,
    agent_name: Optional[str] = None,
    database_name: Optional[str] = None,
    normalized_sql: Optional[str] = None,
    triggered_policy_id: Optional[int] = None,
    triggered_policy_name: Optional[str] = None,
    policy_reason: Optional[str] = None,
    risk_rules: Optional[List[TriggeredRiskRuleSchema]] = None,
    risk_explanation: Optional[str] = None,
    columns: Optional[List[str]] = None,
    truncated: bool = False,
) -> SandboxSessionResponse:
    """Convert a persisted `SandboxSession` into a response strictly labeled `SIMULATED`."""
    resolved_cols = list(columns or [])
    if not resolved_cols and session_row.query_output:
        first_row = session_row.query_output[0]
        if isinstance(first_row, dict):
            resolved_cols = list(first_row.keys())

    return SandboxSessionResponse(
        id=session_row.id,
        agent_id=session_row.agent_id,
        agent_name=agent_name,
        database_connection_id=session_row.database_connection_id,
        database_name=database_name,
        created_by_user_id=session_row.created_by_user_id,
        raw_sql=session_row.raw_sql,
        normalized_sql=normalized_sql,
        operation_type=session_row.operation_type,
        tables_accessed=list(session_row.tables_accessed or []),
        policy_decision=session_row.policy_decision,
        triggered_policy_id=triggered_policy_id,
        triggered_policy_name=triggered_policy_name,
        policy_reason=policy_reason,
        risk_score=session_row.risk_score,
        risk_category=session_row.risk_category,
        risk_rules_triggered=list(risk_rules or []),
        risk_explanation=risk_explanation,
        execution_mode_label="SIMULATED",
        execution_status="SIMULATED",
        executed=False,
        status=session_row.status,
        rolled_back=bool(session_row.rolled_back),
        rows_affected=session_row.rows_affected,
        before_state=dict(session_row.before_state or {}),
        after_state=dict(session_row.after_state or {}),
        columns=resolved_cols,
        query_output=list(session_row.query_output or []),
        truncated=truncated,
        duration_ms=session_row.duration_ms,
        error_message=session_row.error_message,
        created_at=session_row.created_at,
    )


def simulate_query_in_sandbox(
    db: Session,
    *,
    admin: User,
    payload: SandboxSimulateRequest,
    ip_address: str = "unknown",
    execution_hook: Optional[Any] = None,
) -> SandboxSessionResponse:
    """Run an isolated SQLite backup dry-run simulation inside a rolled-back transaction."""
    settings = get_settings()

    try:
        sandbox_dir = resolve_and_validate_sandbox_dir(settings.SANDBOX_TEMP_DIR)
    except SandboxConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=exc.message,
        ) from exc

    agent: Optional[Agent] = None
    if payload.agent_id is not None:
        agent = db.execute(
            select(Agent).where(Agent.id == payload.agent_id)
        ).scalar_one_or_none()
        if agent is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Agent not found.",
            )

    target_db, source_db_path = _resolve_target_source_sqlite_path(
        db,
        agent=agent,
        requested_db_id=payload.database_connection_id,
    )

    extra_sensitive = list(target_db.sensitive_tables or []) if target_db is not None else []

    # 1. AST Validator, Policy Engine & Risk Engine
    validation = validate_sql(
        payload.sql,
        payload.params,
        extra_sensitive_tables=extra_sensitive,
    )
    policy_eval = _evaluate_sandbox_policy(
        db,
        agent=agent,
        validation=validation,
        target_db=target_db,
        params=payload.params,
    )
    risk_eval = assess_risk(validation, extra_sensitive_tables=extra_sensitive)

    rule_schemas = [
        TriggeredRiskRuleSchema(
            name=rule.name,
            points=rule.points,
            description=rule.description,
        )
        for rule in risk_eval.triggered_rules
    ]
    rule_names = [rule.name for rule in risk_eval.triggered_rules]

    safe_raw_sql = scrub_potential_secrets(payload.sql, max_len=settings.SQL_MAX_LENGTH) or ""
    safe_norm_sql = scrub_potential_secrets(
        validation.normalized_sql, max_len=settings.SQL_MAX_LENGTH
    )
    operation_label = validation.operation_type or "INVALID"

    effective_max_rows = payload.max_rows if payload.max_rows is not None else DEFAULT_MAX_ROWS
    max_configured_timeout = float(settings.SANDBOX_TIMEOUT_SECONDS)
    effective_timeout = (
        min(float(payload.timeout_seconds), max_configured_timeout)
        if payload.timeout_seconds is not None
        else max_configured_timeout
    )

    temp_db_path = (sandbox_dir / f"sandbox_{secrets.token_hex(16)}.db").resolve()
    if temp_db_path.parent != sandbox_dir or temp_db_path == source_db_path:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid sandbox temporary file path.",
        )

    sim_status = "COMPLETED"
    rolled_back = True
    rows_affected = 0
    before_state: Dict[str, Any] = {}
    after_state: Dict[str, Any] = {}
    query_output: List[Dict[str, Any]] = []
    columns: List[str] = []
    truncated = False
    duration_ms = 0.0
    error_message: Optional[str] = None

    sim_conn: Optional[sqlite3.Connection] = None

    try:
        # Always create an isolated temp copy via SQLite's online backup API (`?mode=ro` on source)
        _backup_sqlite_database(source_db_path, temp_db_path)

        if not validation.valid or not validation.operation_type:
            sim_status = "BLOCKED"
            error_message = (
                validation.rejection_message
                or "SQL statement was rejected by the security validator."
            )
        else:
            bound_params = _prepare_bound_params(payload.params)

            if payload.enforce_agent_scope and agent is not None:
                allowed_ops = (
                    {"SELECT"}
                    if agent.access_mode == "read_only"
                    else {"SELECT", "INSERT", "UPDATE", "DELETE"}
                )
                allowed_tbls = {
                    t.strip().lower()
                    for t in (agent.allowed_tables or [])
                    if isinstance(t, str) and t.strip()
                }
                denied_tbls = {
                    t.strip().lower()
                    for t in (agent.denied_tables or [])
                    if isinstance(t, str) and t.strip()
                }
                read_only_mode = agent.access_mode == "read_only"
            else:
                allowed_ops = (
                    {"SELECT"}
                    if operation_label == "SELECT"
                    else {"SELECT", "INSERT", "UPDATE", "DELETE"}
                )
                allowed_tbls = {"*"}
                denied_tbls = set()
                read_only_mode = operation_label == "SELECT"

            exec_context = ExecutionPolicyContext.create(
                allowed_operations=allowed_ops,
                allowed_tables=allowed_tbls,
                denied_tables=denied_tbls,
                read_only=read_only_mode,
                timeout_seconds=effective_timeout,
                max_rows=effective_max_rows,
            )

            timed_out_flag = [False]
            authorizer_cb, authorizer_denied_flag = _build_sqlite_authorizer(exec_context)

            sim_conn = sqlite3.connect(
                str(temp_db_path),
                timeout=min(effective_timeout, 5.0),
                detect_types=0,
                isolation_level=None,
                check_same_thread=True,
            )

            setup_cur = sim_conn.cursor()
            setup_cur.execute("PRAGMA foreign_keys = ON")
            setup_cur.close()

            # Capture before_state prior to opening the simulated transaction
            before_state = _capture_table_states(sim_conn, validation.tables)

            # Start explicit transaction (even on SELECT, rolled back unconditionally)
            sim_conn.execute("BEGIN")
            if exec_context.read_only:
                sim_conn.execute("PRAGMA query_only = ON")

            if callable(execution_hook):
                execution_hook(temp_db_path)

            start_perf = time.perf_counter()
            deadline = start_perf + exec_context.timeout_seconds

            def _progress_handler() -> int:
                if time.perf_counter() >= deadline:
                    timed_out_flag[0] = True
                    return 1
                return 0

            sim_conn.set_progress_handler(_progress_handler, PROGRESS_HANDLER_STEP_INTERVAL)
            sim_conn.set_authorizer(authorizer_cb)

            try:
                cur = sim_conn.cursor()
                cur.execute(payload.sql, bound_params)

                if cur.description is not None:
                    columns = [col[0] for col in cur.description]
                    fetched = cur.fetchmany(exec_context.max_rows + 1)
                    truncated = len(fetched) > exec_context.max_rows
                    if truncated:
                        fetched = fetched[: exec_context.max_rows]
                    query_output = [
                        {col: _json_safe_cell(val) for col, val in zip(columns, tup)}
                        for tup in fetched
                    ]
                    rows_affected = 0
                else:
                    rows_affected = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
                cur.close()

                duration_ms = round(max(time.perf_counter() - start_perf, 0.0) * 1000.0, 3)

                # Clear authorizer & timeout handler before snapshotting after_state & rolling back
                sim_conn.set_authorizer(None)
                sim_conn.set_progress_handler(None, 0)

                after_state = _capture_table_states(sim_conn, validation.tables)
            except sqlite3.IntegrityError:
                duration_ms = round(max(time.perf_counter() - start_perf, 0.0) * 1000.0, 3)
                sim_status = "ERROR"
                error_message = IntegrityConstraintError().message
                after_state = dict(before_state)
            except sqlite3.Error as exc:
                duration_ms = round(max(time.perf_counter() - start_perf, 0.0) * 1000.0, 3)
                err_lower = str(exc).lower()
                after_state = dict(before_state)
                if timed_out_flag[0] or "interrupted" in err_lower:
                    sim_status = "TIMEOUT"
                    error_message = QueryTimeoutError().message
                elif authorizer_denied_flag[0] or "not authorized" in err_lower:
                    sim_status = "BLOCKED"
                    error_message = AuthorizerDeniedError().message
                elif "readonly" in err_lower or "read-only" in err_lower or "query_only" in err_lower:
                    sim_status = "BLOCKED"
                    error_message = ReadOnlyViolationError().message
                elif "binding" in err_lower or "parameter" in err_lower:
                    sim_status = "BLOCKED"
                    error_message = ParameterBindingError().message
                else:
                    sim_status = "ERROR"
                    error_message = "Sandbox query simulation failed."
            finally:
                # Always clear callbacks and ROLLBACK transaction on the temp DB
                try:
                    sim_conn.set_authorizer(None)
                    sim_conn.set_progress_handler(None, 0)
                except Exception:
                    pass
                try:
                    if sim_conn.in_transaction:
                        sim_conn.execute("ROLLBACK")
                    rolled_back = True
                except Exception:
                    try:
                        sim_conn.rollback()
                    except Exception:
                        pass
                    rolled_back = True

    except ParameterBindingError as exc:
        sim_status = "BLOCKED"
        error_message = exc.message
    except DatabaseExecutionError as exc:
        sim_status = "TIMEOUT" if isinstance(exc, QueryTimeoutError) else "ERROR"
        error_message = exc.message
    except Exception:
        sim_status = "ERROR"
        error_message = "Sandbox query simulation encountered an internal error."
    finally:
        if sim_conn is not None:
            try:
                sim_conn.set_authorizer(None)
                sim_conn.set_progress_handler(None, 0)
                if sim_conn.in_transaction:
                    sim_conn.rollback()
                sim_conn.close()
            except Exception:
                pass
        _cleanup_sandbox_temp_files(temp_db_path)

    session_row = SandboxSession(
        agent_id=agent.id if agent is not None else None,
        database_connection_id=target_db.id if target_db is not None else None,
        created_by_user_id=admin.id,
        query_request_id=None,
        raw_sql=safe_raw_sql,
        operation_type=operation_label,
        tables_accessed=list(validation.tables),
        policy_decision=policy_eval.decision,
        risk_score=risk_eval.score,
        risk_category=risk_eval.category,
        execution_mode_label="SIMULATED",
        status=sim_status,
        rolled_back=rolled_back,
        rows_affected=rows_affected,
        before_state=before_state,
        after_state=after_state,
        query_output=query_output[:50],
        duration_ms=duration_ms,
        error_message=error_message,
    )
    db.add(session_row)
    db.flush()

    audit_event = (
        "SANDBOX_SIMULATED"
        if sim_status == "COMPLETED"
        else (
            "SANDBOX_SIMULATION_BLOCKED"
            if sim_status == "BLOCKED"
            else "SANDBOX_SIMULATION_FAILED"
        )
    )
    db.add(
        AuditLog(
            event_type=audit_event,
            actor_type="admin",
            user_id=admin.id,
            agent_id=agent.id if agent is not None else None,
            database_connection_id=target_db.id if target_db is not None else None,
            policy_id=policy_eval.triggered_policy_id,
            sql_statement=safe_norm_sql if validation.valid else None,
            decision=policy_eval.decision,
            risk_score=risk_eval.score,
            risk_category=risk_eval.category,
            reason=error_message or policy_eval.reason,
            details={
                "sandbox_session_id": session_row.id,
                "execution_mode_label": "SIMULATED",
                "status": sim_status,
                "rolled_back": rolled_back,
                "operation_type": operation_label,
                "tables_accessed": list(validation.tables),
                "rows_affected": rows_affected,
                "duration_ms": duration_ms,
                "risk_rules_triggered": rule_names,
            },
            ip_address=ip_address,
        )
    )
    db.commit()
    db.refresh(session_row)

    return serialize_sandbox_session(
        session_row,
        agent_name=agent.name if agent is not None else None,
        database_name=target_db.name if target_db is not None else "demo-database",
        normalized_sql=safe_norm_sql,
        triggered_policy_id=policy_eval.triggered_policy_id,
        triggered_policy_name=policy_eval.triggered_policy_name,
        policy_reason=policy_eval.reason,
        risk_rules=rule_schemas,
        risk_explanation=risk_eval.explanation,
        columns=columns,
        truncated=truncated,
    )
