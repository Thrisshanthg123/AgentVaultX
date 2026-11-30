"""Hardened database query execution service (`backend/app/services/db_adapter.py`).

All agent and sandbox SQL execution passes strictly through this module.

Security guarantees:
- Opens a fresh, isolated `sqlite3.Connection` per execution call and closes it unconditionally.
- Enforces `PRAGMA foreign_keys = ON` on every connection.
- Enforces `PRAGMA query_only = ON` whenever `read_only=True`.
- Installs a strict `sqlite3` `set_authorizer` callback BEFORE running any statement so every
  action code, operation, database schema, table, and SQL function not explicitly permitted
  by the policy context is denied at SQLite's C preparation layer (`SQLITE_DENY`).
- Installs a `set_progress_handler` deadline callback enforcing deterministic query timeouts.
- Fetches at most `max_rows` rows via `cursor.fetchmany(max_rows + 1)` to prevent memory exhaustion.
- Accepts parameterized queries ONLY (validated via Phase 4 `validate_sql` AST validator and
  bound parameter type checks — never string formatting or `executescript`).
- Never includes SQL text, bound parameter values, connection URLs, or stack traces in raised errors.
- Preserves a clean `database_type` adapter abstraction (`sqlite` / `postgresql`) so PostgreSQL
  execution can be added later without changing callers.
"""

from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import math
from pathlib import Path
import sqlite3
import time
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple, Union
from urllib.parse import unquote

from app.security.sql_validator import (
    ALLOWED_OPERATIONS,
    DEFAULT_ALLOWED_FUNCTION_NAMES,
    ParamsType,
    validate_sql,
)
from app.utils.db_adapter import detect_database_type

DEFAULT_QUERY_TIMEOUT_SECONDS = 5.0
MAX_QUERY_TIMEOUT_SECONDS = 60.0
DEFAULT_MAX_ROWS = 100
MAX_ALLOWED_ROW_LIMIT = 10_000
PROGRESS_HANDLER_STEP_INTERVAL = 250

_PARAMETER_REJECTION_CODES = frozenset(
    {
        "UNPARAMETERIZED_LITERAL",
        "PARAM_COUNT_MISMATCH",
        "PARAM_STYLE_MISMATCH",
        "MIXED_PLACEHOLDER_STYLES",
        "INVALID_PARAMS",
    }
)


# ---------------------------------------------------------------------------
# Safe Exception Hierarchy (never echoes SQL text, params, paths, or tracebacks)
# ---------------------------------------------------------------------------


class DatabaseExecutionError(Exception):
    """Base safe exception for database execution failures."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


class AuthorizerDeniedError(DatabaseExecutionError):
    """Raised when `sqlite3` `set_authorizer` blocks a disallowed operation, table, or function."""

    def __init__(
        self,
        message: str = "Database authorizer blocked an operation or table not permitted by policy.",
    ) -> None:
        super().__init__("AUTHORIZER_DENIED", message)


class ReadOnlyViolationError(DatabaseExecutionError):
    """Raised when `PRAGMA query_only=ON` blocks a write operation on a read-only connection."""

    def __init__(
        self,
        message: str = "Write operation blocked because the connection is enforced read-only.",
    ) -> None:
        super().__init__("READ_ONLY_VIOLATION", message)


class QueryTimeoutError(DatabaseExecutionError):
    """Raised when `set_progress_handler` aborts a query that exceeds `timeout_seconds`."""

    def __init__(
        self,
        message: str = "Database query exceeded the maximum allowed execution time.",
    ) -> None:
        super().__init__("QUERY_TIMEOUT", message)


class ParameterBindingError(DatabaseExecutionError):
    """Raised when SQL is not properly parameterized or bound parameters are invalid."""

    def __init__(
        self,
        message: str = "Only parameterized SQL queries with valid bound parameters are permitted.",
    ) -> None:
        super().__init__("PARAMETERIZATION_REQUIRED", message)


class IntegrityConstraintError(DatabaseExecutionError):
    """Raised when a write violates a database foreign-key, unique, NOT NULL, or CHECK constraint."""

    def __init__(
        self,
        message: str = "Database integrity constraint was violated.",
    ) -> None:
        super().__init__("INTEGRITY_CONSTRAINT_VIOLATION", message)


# ---------------------------------------------------------------------------
# Execution Policy Context & Result Dataclasses
# ---------------------------------------------------------------------------


def _normalize_operations(ops: Sequence[str] | FrozenSet[str] | set[str]) -> FrozenSet[str]:
    normalized = set()
    for op in ops:
        if not isinstance(op, str):
            raise DatabaseExecutionError(
                "INVALID_EXECUTION_CONTEXT",
                "Allowed operations in execution policy context must be strings.",
            )
        cleaned = op.strip().upper()
        if cleaned == "*":
            normalized.update(ALLOWED_OPERATIONS)
        elif cleaned in ALLOWED_OPERATIONS:
            normalized.add(cleaned)
        else:
            raise DatabaseExecutionError(
                "INVALID_EXECUTION_CONTEXT",
                "Unsupported SQL operation in execution policy context.",
            )
    return frozenset(normalized)


def _normalize_tables(tables: Sequence[str] | FrozenSet[str] | set[str]) -> FrozenSet[str]:
    normalized = set()
    for tbl in tables:
        if not isinstance(tbl, str):
            raise DatabaseExecutionError(
                "INVALID_EXECUTION_CONTEXT",
                "Table names in execution policy context must be strings.",
            )
        cleaned = tbl.strip().lower()
        if cleaned:
            normalized.add(cleaned)
    return frozenset(normalized)


@dataclass(frozen=True)
class ExecutionPolicyContext:
    """Least-privilege execution scope enforced at the database connection level."""

    allowed_operations: FrozenSet[str]
    allowed_tables: FrozenSet[str]
    denied_tables: FrozenSet[str] = frozenset()
    allowed_functions: FrozenSet[str] = DEFAULT_ALLOWED_FUNCTION_NAMES
    read_only: bool = True
    timeout_seconds: float = DEFAULT_QUERY_TIMEOUT_SECONDS
    max_rows: int = DEFAULT_MAX_ROWS

    @classmethod
    def create(
        cls,
        *,
        allowed_operations: Sequence[str] | FrozenSet[str] | set[str],
        allowed_tables: Sequence[str] | FrozenSet[str] | set[str],
        denied_tables: Sequence[str] | FrozenSet[str] | set[str] = (),
        allowed_functions: Optional[Sequence[str] | FrozenSet[str] | set[str]] = None,
        read_only: bool = True,
        timeout_seconds: float = DEFAULT_QUERY_TIMEOUT_SECONDS,
        max_rows: int = DEFAULT_MAX_ROWS,
    ) -> "ExecutionPolicyContext":
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(float(timeout_seconds))
            or float(timeout_seconds) <= 0
            or float(timeout_seconds) > MAX_QUERY_TIMEOUT_SECONDS
        ):
            raise DatabaseExecutionError(
                "INVALID_EXECUTION_CONTEXT",
                "Query timeout_seconds must be a positive number up to 60 seconds.",
            )

        if (
            isinstance(max_rows, bool)
            or not isinstance(max_rows, int)
            or max_rows < 1
            or max_rows > MAX_ALLOWED_ROW_LIMIT
        ):
            raise DatabaseExecutionError(
                "INVALID_EXECUTION_CONTEXT",
                "Query max_rows must be an integer between 1 and 10000.",
            )

        resolved_functions = (
            frozenset(fn.strip().lower() for fn in allowed_functions if isinstance(fn, str) and fn.strip())
            if allowed_functions is not None
            else DEFAULT_ALLOWED_FUNCTION_NAMES
        )

        return cls(
            allowed_operations=_normalize_operations(allowed_operations),
            allowed_tables=_normalize_tables(allowed_tables),
            denied_tables=_normalize_tables(denied_tables),
            allowed_functions=resolved_functions,
            read_only=bool(read_only),
            timeout_seconds=float(timeout_seconds),
            max_rows=max_rows,
        )


@dataclass(frozen=True)
class QueryExecutionResult:
    """Structured output returned by `execute_query`."""

    rows: List[Dict[str, Any]]
    columns: List[str]
    rows_affected: int
    duration: float
    duration_ms: float
    truncated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rows": self.rows,
            "columns": self.columns,
            "rows_affected": self.rows_affected,
            "duration": self.duration,
            "duration_ms": self.duration_ms,
            "truncated": self.truncated,
        }


# ---------------------------------------------------------------------------
# Parameter Normalization & Validation
# ---------------------------------------------------------------------------


def _validate_scalar_param(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str, bytes)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ParameterBindingError("Bound float parameters must be finite.")
        return value
    raise ParameterBindingError(
        "Bound parameters may contain only scalar primitive values."
    )


def _prepare_bound_params(
    params: ParamsType,
) -> Union[Tuple[Any, ...], Dict[str, Any]]:
    if params is None:
        return ()
    if isinstance(params, Mapping):
        cleaned_dict: Dict[str, Any] = {}
        for key, val in params.items():
            if not isinstance(key, str) or not key:
                raise ParameterBindingError("Named parameter keys must be non-empty strings.")
            cleaned_dict[key] = _validate_scalar_param(val)
        return cleaned_dict
    if isinstance(params, (str, bytes, bytearray)) or not isinstance(params, Sequence):
        raise ParameterBindingError("Parameters must be a sequence, mapping, or None.")
    return tuple(_validate_scalar_param(item) for item in params)


# ---------------------------------------------------------------------------
# SQLite Authorizer Construction
# ---------------------------------------------------------------------------


def _is_table_permitted(
    raw_table: Optional[str],
    allowed_tables: FrozenSet[str],
    denied_tables: FrozenSet[str],
) -> bool:
    if not raw_table or not isinstance(raw_table, str):
        return False
    norm = raw_table.strip().lower()
    if not norm or norm.startswith("sqlite_") or norm.startswith("pragma_"):
        return False
    if norm in denied_tables:
        return False
    if "*" in allowed_tables:
        return True
    return norm in allowed_tables


def _build_sqlite_authorizer(
    context: ExecutionPolicyContext,
) -> Tuple[Callable[[int, Optional[str], Optional[str], Optional[str], Optional[str]], int], List[bool]]:
    """Build a default-deny `sqlite3` authorizer callback and a `[was_denied]` flag cell."""
    denied_flag = [False]
    allowed_ops = context.allowed_operations
    allowed_tables = context.allowed_tables
    denied_tables = context.denied_tables
    allowed_funcs = context.allowed_functions

    def _deny() -> int:
        denied_flag[0] = True
        return sqlite3.SQLITE_DENY

    def _authorizer(
        action: int,
        arg1: Optional[str],
        arg2: Optional[str],
        dbname: Optional[str],
        _source: Optional[str],
    ) -> int:
        # Forbid temp or attached schemas; only primary 'main' database (or None) is permitted
        if dbname is not None and dbname.lower() != "main":
            return _deny()

        if action == sqlite3.SQLITE_SELECT:
            if "SELECT" in allowed_ops:
                return sqlite3.SQLITE_OK
            return _deny()

        if action == sqlite3.SQLITE_READ:
            if not allowed_ops:
                return _deny()
            if (
                arg1
                and arg1.strip().lower() == "sqlite_sequence"
                and ("INSERT" in allowed_ops or "DELETE" in allowed_ops)
            ):
                return sqlite3.SQLITE_OK
            if _is_table_permitted(arg1, allowed_tables, denied_tables):
                return sqlite3.SQLITE_OK
            return _deny()

        if action == sqlite3.SQLITE_INSERT:
            if "INSERT" in allowed_ops and _is_table_permitted(arg1, allowed_tables, denied_tables):
                return sqlite3.SQLITE_OK
            return _deny()

        if action == sqlite3.SQLITE_UPDATE:
            if (
                arg1
                and arg1.strip().lower() == "sqlite_sequence"
                and ("INSERT" in allowed_ops or "DELETE" in allowed_ops)
            ):
                return sqlite3.SQLITE_OK
            if "UPDATE" in allowed_ops and _is_table_permitted(arg1, allowed_tables, denied_tables):
                return sqlite3.SQLITE_OK
            return _deny()

        if action == sqlite3.SQLITE_DELETE:
            if "DELETE" in allowed_ops and _is_table_permitted(arg1, allowed_tables, denied_tables):
                return sqlite3.SQLITE_OK
            return _deny()

        if action == sqlite3.SQLITE_FUNCTION:
            fn_name = (arg2 or "").strip().lower()
            if fn_name and fn_name in allowed_funcs:
                return sqlite3.SQLITE_OK
            return _deny()

        if action == sqlite3.SQLITE_RECURSIVE:
            if "SELECT" in allowed_ops:
                return sqlite3.SQLITE_OK
            return _deny()

        # Default deny for DDL, PRAGMA, ATTACH/DETACH, TRANSACTION, SAVEPOINT, ANALYZE, etc.
        return _deny()

    return _authorizer, denied_flag


def _resolve_sqlite_target(connection_url: str) -> str:
    prefix = "sqlite:///"
    if not connection_url.startswith(prefix):
        raise DatabaseExecutionError(
            "INVALID_CONNECTION_URL",
            "Invalid SQLite database connection configuration.",
        )
    raw_target = unquote(connection_url[len(prefix) :]).strip()
    if not raw_target:
        raise DatabaseExecutionError(
            "INVALID_CONNECTION_URL",
            "SQLite database target path is missing.",
        )
    if raw_target == ":memory:" or raw_target.startswith("file::memory:"):
        return ":memory:"

    resolved_path = Path(raw_target).resolve()
    if not resolved_path.is_file():
        raise DatabaseExecutionError(
            "DATABASE_UNAVAILABLE",
            "Target database file does not exist or is unreachable.",
        )
    return str(resolved_path)


# ---------------------------------------------------------------------------
# Database-Type Execution Adapter Abstraction
# ---------------------------------------------------------------------------


class BaseQueryExecutionAdapter(ABC):
    """Abstract query execution adapter isolating engine-specific guards."""

    database_type: str

    @abstractmethod
    def execute_query(
        self,
        connection_url: str,
        sql: str,
        params: ParamsType = None,
        *,
        context: ExecutionPolicyContext,
    ) -> QueryExecutionResult:
        """Validate and execute a single parameterized SQL query within `context`."""


class SQLiteQueryExecutionAdapter(BaseQueryExecutionAdapter):
    """Hardened SQLite execution adapter using a dedicated `sqlite3` connection per call."""

    database_type = "sqlite"

    def execute_query(
        self,
        connection_url: str,
        sql: str,
        params: ParamsType = None,
        *,
        context: ExecutionPolicyContext,
    ) -> QueryExecutionResult:
        # 1. Enforce AST-level parameterization and single-statement DML/SELECT safety
        validation = validate_sql(sql, params)
        if not validation.valid:
            code = validation.rejection_code or "INVALID_SQL"
            if code in _PARAMETER_REJECTION_CODES:
                raise ParameterBindingError()
            raise DatabaseExecutionError(
                code,
                validation.rejection_message
                or "SQL statement was rejected by the security validator.",
            )

        bound_params = _prepare_bound_params(params)
        sqlite_target = _resolve_sqlite_target(connection_url)

        conn: Optional[sqlite3.Connection] = None
        timed_out_flag = [False]
        authorizer_cb, authorizer_denied_flag = _build_sqlite_authorizer(context)

        start_perf = time.perf_counter()
        deadline = start_perf + context.timeout_seconds

        def _progress_handler() -> int:
            if time.perf_counter() >= deadline:
                timed_out_flag[0] = True
                return 1
            return 0

        try:
            conn = sqlite3.connect(
                sqlite_target,
                timeout=min(context.timeout_seconds, 5.0),
                detect_types=0,
                isolation_level=None,
                check_same_thread=True,
            )

            # Configure connection-level PRAGMAs (and explicit DML transaction) BEFORE authorizer
            setup_cursor = conn.cursor()
            setup_cursor.execute("PRAGMA foreign_keys = ON")
            if context.read_only:
                setup_cursor.execute("PRAGMA query_only = ON")
            elif validation.operation_type in ("INSERT", "UPDATE", "DELETE"):
                setup_cursor.execute("BEGIN")
            setup_cursor.close()

            # Install progress-handler timeout & C-level authorizer
            conn.set_progress_handler(_progress_handler, PROGRESS_HANDLER_STEP_INTERVAL)
            conn.set_authorizer(authorizer_cb)

            cursor = conn.cursor()
            cursor.execute(sql, bound_params)

            if cursor.description is not None:
                columns = [col[0] for col in cursor.description]
                fetched_tuples = cursor.fetchmany(context.max_rows + 1)
                truncated = len(fetched_tuples) > context.max_rows
                if truncated:
                    fetched_tuples = fetched_tuples[: context.max_rows]
                rows = [dict(zip(columns, tup)) for tup in fetched_tuples]
                rows_affected = 0
                cursor.close()
                conn.set_authorizer(None)
                conn.set_progress_handler(None, 0)
            else:
                columns = []
                rows = []
                truncated = False
                rows_affected = cursor.rowcount if cursor.rowcount and cursor.rowcount > 0 else 0
                cursor.close()
                conn.set_authorizer(None)
                conn.set_progress_handler(None, 0)
                if conn.in_transaction:
                    conn.execute("COMMIT")

            elapsed_seconds = max(time.perf_counter() - start_perf, 0.0)
            return QueryExecutionResult(
                rows=rows,
                columns=columns,
                rows_affected=rows_affected,
                duration=round(elapsed_seconds, 6),
                duration_ms=round(elapsed_seconds * 1000.0, 3),
                truncated=truncated,
            )

        except DatabaseExecutionError:
            if conn is not None:
                try:
                    conn.set_authorizer(None)
                    conn.set_progress_handler(None, 0)
                    conn.rollback()
                except Exception:
                    pass
            raise
        except sqlite3.IntegrityError:
            if conn is not None:
                try:
                    conn.set_authorizer(None)
                    conn.set_progress_handler(None, 0)
                    conn.rollback()
                except Exception:
                    pass
            raise IntegrityConstraintError() from None
        except sqlite3.Error as exc:
            err_lower = str(exc).lower()
            if conn is not None:
                try:
                    conn.set_authorizer(None)
                    conn.set_progress_handler(None, 0)
                    conn.rollback()
                except Exception:
                    pass

            if timed_out_flag[0] or "interrupted" in err_lower:
                raise QueryTimeoutError() from None
            if authorizer_denied_flag[0] or "not authorized" in err_lower:
                raise AuthorizerDeniedError() from None
            if "readonly" in err_lower or "read-only" in err_lower or "query_only" in err_lower:
                raise ReadOnlyViolationError() from None
            if "binding" in err_lower or "parameter" in err_lower:
                raise ParameterBindingError() from None

            raise DatabaseExecutionError(
                "EXECUTION_ERROR",
                "Database query execution failed.",
            ) from None
        except Exception:
            if conn is not None:
                try:
                    conn.set_authorizer(None)
                    conn.set_progress_handler(None, 0)
                    conn.rollback()
                except Exception:
                    pass
            raise DatabaseExecutionError(
                "EXECUTION_ERROR",
                "Database query execution failed.",
            ) from None
        finally:
            if conn is not None:
                try:
                    conn.set_authorizer(None)
                    conn.set_progress_handler(None, 0)
                    conn.close()
                except Exception:
                    pass


class PostgresQueryExecutionAdapter(BaseQueryExecutionAdapter):
    """PostgreSQL execution adapter placeholder preserving the `database_type` abstraction."""

    database_type = "postgresql"

    def execute_query(
        self,
        connection_url: str,
        sql: str,
        params: ParamsType = None,
        *,
        context: ExecutionPolicyContext,
    ) -> QueryExecutionResult:
        _ = (connection_url, sql, params, context)
        raise DatabaseExecutionError(
            "POSTGRES_ADAPTER_PENDING",
            "PostgreSQL query execution adapter is not yet configured in this environment.",
        )


_EXECUTION_ADAPTERS: Dict[str, BaseQueryExecutionAdapter] = {
    "sqlite": SQLiteQueryExecutionAdapter(),
    "postgresql": PostgresQueryExecutionAdapter(),
}


def get_query_execution_adapter(database_type: str) -> BaseQueryExecutionAdapter:
    """Return the `BaseQueryExecutionAdapter` registered for `database_type`."""
    normalized = (database_type or "").strip().lower()
    if normalized == "postgres":
        normalized = "postgresql"
    adapter = _EXECUTION_ADAPTERS.get(normalized)
    if adapter is None:
        raise DatabaseExecutionError(
            "UNSUPPORTED_DATABASE_TYPE",
            "Unsupported target database type.",
        )
    return adapter


def execute_parameterized_query(
    connection_url: str,
    sql: str,
    params: ParamsType = None,
    *,
    allowed_operations: Sequence[str] | FrozenSet[str] | set[str],
    allowed_tables: Sequence[str] | FrozenSet[str] | set[str],
    denied_tables: Sequence[str] | FrozenSet[str] | set[str] = (),
    read_only: bool = True,
    timeout_seconds: float = DEFAULT_QUERY_TIMEOUT_SECONDS,
    max_rows: int = DEFAULT_MAX_ROWS,
    database_type: Optional[str] = None,
) -> QueryExecutionResult:
    """High-level entrypoint executing a parameterized SQL query via the `database_type` adapter."""
    resolved_type = database_type
    if not resolved_type:
        try:
            resolved_type = detect_database_type(connection_url)
        except ValueError:
            raise DatabaseExecutionError(
                "UNSUPPORTED_DATABASE_TYPE",
                "Unsupported target database connection scheme.",
            ) from None

    context = ExecutionPolicyContext.create(
        allowed_operations=allowed_operations,
        allowed_tables=allowed_tables,
        denied_tables=denied_tables,
        read_only=read_only,
        timeout_seconds=timeout_seconds,
        max_rows=max_rows,
    )
    adapter = get_query_execution_adapter(resolved_type)
    return adapter.execute_query(
        connection_url,
        sql,
        params,
        context=context,
    )
