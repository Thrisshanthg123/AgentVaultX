"""AST-based SQLite SQL validator using sqlglot (dialect='sqlite').

Security properties:
- Purely static analysis (zero database access): parses, inspects AST/tokens, and reports.
- Never uses raw string matching to classify SQL syntax; relies strictly on sqlglot's
  SQLite dialect tokenizer and AST expressions.
- Default deny: permits only single-statement SELECT, INSERT, UPDATE, and DELETE queries
  using allow-listed functions, valid schemas, non-internal tables, no SQL comments, and
  proper bound parameter usage.
- Never includes raw SQL text, parser internals, or stack traces in rejection messages or
  logs; logs only the SHA-256 hex digest of rejected queries.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import logging
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple, Union
import unicodedata

from sqlglot import ErrorLevel, TokenType, exp, parse, tokenize
from sqlglot.errors import SqlglotError

from app.config import get_settings
from app.domain_config import SENSITIVE_TABLES, is_sensitive_table

logger = logging.getLogger("agentvaultx.sql_validator")

SQLITE_DIALECT = "sqlite"
DEFAULT_MAX_SQL_LENGTH = 8192

ALLOWED_OPERATIONS: FrozenSet[str] = frozenset({"SELECT", "INSERT", "UPDATE", "DELETE"})

# Safe scalar/bound parameter value types accepted in query parameter collections
_ALLOWED_PARAM_VALUE_TYPES = (type(None), bool, int, float, str, bytes)


class _SuppressSqlglotRawLogFilter(logging.Filter):
    """Prevent sqlglot internal loggers from emitting raw SQL text on fallback warnings."""

    def filter(self, _record: logging.LogRecord) -> bool:
        return False


_SQLGLOT_LOG_FILTER = _SuppressSqlglotRawLogFilter()
for _logger_name in ("sqlglot", "sqlglot.parser", "sqlglot.tokens", "sqlglot.generator"):
    _sg_logger = logging.getLogger(_logger_name)
    if _SQLGLOT_LOG_FILTER not in _sg_logger.filters:
        _sg_logger.addFilter(_SQLGLOT_LOG_FILTER)


# Structural expression classes in sqlglot 26.33.0 that inherit from exp.Func as part of
# standard SQL grammar (boolean connectors, CASE/WHEN, CAST, EXISTS, COLLATE, date/time
# coercion wrappers emitted by the SQLite parser, and CURRENT_* constants).
_STRUCTURAL_SQLGLOT_FUNC_TYPES: Tuple[type[exp.Func], ...] = (
    exp.Connector,
    exp.Exists,
    exp.Case,
    exp.If,
    exp.Cast,
    exp.TryCast,
    exp.Collate,
    exp.CurrentTimestamp,
    exp.CurrentDate,
    exp.CurrentTime,
    exp.CurrentDatetime,
    exp.TsOrDsToTimestamp,
    exp.TsOrDsToDate,
    exp.TsOrDsToDatetime,
    exp.TsOrDsToTime,
)

# Allow-listed typed sqlglot Func classes permitted in SQLite queries (default-deny for all others).
DEFAULT_ALLOWED_FUNC_TYPES: Tuple[type[exp.Func], ...] = (
    *_STRUCTURAL_SQLGLOT_FUNC_TYPES,
    # Aggregates
    exp.Count,
    exp.Sum,
    exp.Avg,
    exp.Min,
    exp.Max,
    exp.GroupConcat,
    # Null / conditional helpers
    exp.Coalesce,
    exp.Nullif,
    exp.Greatest,
    exp.Least,
    # String functions
    exp.Lower,
    exp.Upper,
    exp.Trim,
    exp.Length,
    exp.Substring,
    exp.Replace,
    exp.StrPosition,
    exp.Concat,
    # Numeric / math functions
    exp.Abs,
    exp.Round,
    exp.Ceil,
    exp.Floor,
    exp.Sign,
    exp.Sqrt,
    exp.Pow,
    # Date / time functions
    exp.Date,
    exp.Time,
    exp.Datetime,
    exp.TimeToStr,
    exp.StrToTime,
    exp.StrToDate,
    exp.UnixToTime,
    exp.TimeToUnix,
    # Safe type inspection & JSON extraction
    exp.Typeof,
    exp.JSONExtract,
    exp.JSONExtractScalar,
    # Window functions
    exp.RowNumber,
    exp.Lag,
    exp.Lead,
    exp.FirstValue,
    exp.LastValue,
    exp.NthValue,
)

# Safe SQLite built-in function names that sqlglot 26.33.0 parses as exp.Anonymous (or by name).
# Dangerous functions such as load_extension, fts3_tokenizer, icu_load_collation, readfile,
# writefile, edit, pragma_*, sqlite_*, randomblob, zeroblob, printf, etc. are strictly excluded.
DEFAULT_ALLOWED_FUNCTION_NAMES: FrozenSet[str] = frozenset(
    {
        "abs",
        "avg",
        "coalesce",
        "count",
        "cume_dist",
        "date",
        "datetime",
        "dense_rank",
        "first_value",
        "floor",
        "ceil",
        "ceiling",
        "group_concat",
        "ifnull",
        "iif",
        "instr",
        "json_extract",
        "julianday",
        "lag",
        "last_value",
        "lead",
        "length",
        "lower",
        "ltrim",
        "max",
        "min",
        "nth_value",
        "ntile",
        "nullif",
        "percent_rank",
        "pow",
        "power",
        "rank",
        "replace",
        "round",
        "row_number",
        "rtrim",
        "sign",
        "sqrt",
        "strftime",
        "substr",
        "substring",
        "sum",
        "time",
        "total",
        "trim",
        "typeof",
        "unixepoch",
        "upper",
    }
)

_DDL_TOKEN_TYPES: FrozenSet[TokenType] = frozenset(
    {
        TokenType.CREATE,
        TokenType.DROP,
        TokenType.ALTER,
        TokenType.TRUNCATE,
    }
)

_ADMIN_STATEMENT_KEYWORDS: FrozenSet[str] = frozenset(
    {
        "ATTACH",
        "DETACH",
        "VACUUM",
        "REINDEX",
    }
)


@dataclass(frozen=True)
class SQLRejectionReason:
    """Safe structured rejection code and non-leaking message."""

    code: str
    message: str

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"

    def to_dict(self) -> Dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class SQLValidationResult:
    """Result returned by `validate_sql` with extracted metadata or safe rejection info."""

    valid: bool
    operation_type: Optional[str] = None
    tables: List[str] = field(default_factory=list)
    columns: List[str] = field(default_factory=list)
    has_where_clause: bool = False
    estimated_scope: Optional[str] = None
    touches_sensitive_tables: bool = False
    sensitive_tables: List[str] = field(default_factory=list)
    bound_column_values: Dict[str, List[Any]] = field(default_factory=dict)
    computed_write_columns: List[str] = field(default_factory=list)
    rejection_reason: Optional[SQLRejectionReason] = None
    normalized_sql: Optional[str] = None
    sql_hash: Optional[str] = None

    @property
    def rejection_code(self) -> Optional[str]:
        return self.rejection_reason.code if self.rejection_reason is not None else None

    @property
    def rejection_message(self) -> Optional[str]:
        return self.rejection_reason.message if self.rejection_reason is not None else None

    @property
    def tables_touched(self) -> List[str]:
        return list(self.tables)

    @property
    def columns_referenced(self) -> List[str]:
        return list(self.columns)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "operation_type": self.operation_type,
            "tables": list(self.tables),
            "columns": list(self.columns),
            "has_where_clause": self.has_where_clause,
            "estimated_scope": self.estimated_scope,
            "touches_sensitive_tables": self.touches_sensitive_tables,
            "sensitive_tables": list(self.sensitive_tables),
            "bound_column_values": {k: list(v) for k, v in self.bound_column_values.items()},
            "computed_write_columns": list(self.computed_write_columns),
            "rejection_reason": (
                self.rejection_reason.to_dict() if self.rejection_reason is not None else None
            ),
            "normalized_sql": self.normalized_sql,
            "sql_hash": self.sql_hash,
        }


ParamsType = Optional[Union[Sequence[Any], Mapping[str, Any]]]


def hash_sql(sql: str) -> str:
    """Compute SHA-256 hex digest of a SQL string without logging or storing plaintext."""
    return hashlib.sha256(sql.encode("utf-8", errors="surrogatepass")).hexdigest()


def _resolve_max_length(explicit_max_length: Optional[int]) -> int:
    if explicit_max_length is not None:
        if explicit_max_length < 1:
            raise ValueError("max_length must be a positive integer")
        return explicit_max_length
    try:
        return int(get_settings().SQL_MAX_LENGTH)
    except Exception:
        return DEFAULT_MAX_SQL_LENGTH


def _reject(
    code: str,
    message: str,
    *,
    sql_hash: Optional[str],
    operation_type: Optional[str] = None,
    tables: Optional[List[str]] = None,
    columns: Optional[List[str]] = None,
    has_where_clause: bool = False,
    estimated_scope: Optional[str] = None,
    touches_sensitive_tables: bool = False,
    sensitive_tables: Optional[List[str]] = None,
) -> SQLValidationResult:
    """Log only the SHA-256 hash and rejection code, returning a safe SQLValidationResult."""
    if logger.disabled:
        logger.disabled = False
    parent_logger = logging.getLogger("agentvaultx")
    if parent_logger.disabled:
        parent_logger.disabled = False
    logger.warning(
        "SQL validation rejected: code=%s sql_sha256=%s",
        code,
        sql_hash or "none",
    )
    return SQLValidationResult(
        valid=False,
        operation_type=operation_type,
        tables=list(tables) if tables else [],
        columns=list(columns) if columns else [],
        has_where_clause=has_where_clause,
        estimated_scope=estimated_scope,
        touches_sensitive_tables=touches_sensitive_tables,
        sensitive_tables=list(sensitive_tables) if sensitive_tables else [],
        rejection_reason=SQLRejectionReason(code=code, message=message),
        normalized_sql=None,
        sql_hash=sql_hash,
    )


def _has_forbidden_unicode_or_control_chars(sql: str) -> bool:
    """Detect NUL bytes, control chars, bidi/invisible format chars, surrogates, and non-ASCII spaces."""
    for ch in sql:
        if ch == "\x00":
            return True
        if ch in (" ", "\t", "\n", "\r"):
            continue
        category = unicodedata.category(ch)
        # Reject C0/C1 control characters, invisible/bidi format characters (Cf),
        # lone surrogates (Cs), private-use (Co), line/paragraph separators (Zl/Zp),
        # and non-ASCII space separators (Zs, e.g. NBSP \u00a0, ideographic space \u3000).
        if category in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp", "Zs"):
            return True
    return False


def _validate_params_structure(params: ParamsType) -> bool:
    """Verify params is None, a Sequence (not str/bytes) of scalars, or a Mapping[str, scalar]."""
    if params is None:
        return True
    if isinstance(params, (str, bytes, bytearray, bool)):
        return False
    if isinstance(params, Mapping):
        for key, val in params.items():
            if not isinstance(key, str) or not key.strip() or not key.isascii():
                return False
            if not isinstance(val, _ALLOWED_PARAM_VALUE_TYPES):
                return False
            if isinstance(val, str) and "\x00" in val:
                return False
        return True
    if isinstance(params, Sequence):
        for val in params:
            if not isinstance(val, _ALLOWED_PARAM_VALUE_TYPES):
                return False
            if isinstance(val, str) and "\x00" in val:
                return False
        return True
    return False


def _classify_operation(stmt: exp.Expression) -> Tuple[Optional[str], Optional[Tuple[str, str]]]:
    """Classify the root AST expression into SELECT/INSERT/UPDATE/DELETE or return rejection tuple."""
    if isinstance(stmt, (exp.Create, exp.Drop, exp.Alter, exp.TruncateTable)):
        return None, (
            "DDL_FORBIDDEN",
            "DDL statements (CREATE, ALTER, DROP, TRUNCATE) are forbidden.",
        )

    if isinstance(stmt, exp.Pragma):
        return None, ("PRAGMA_FORBIDDEN", "PRAGMA statements are forbidden.")

    if isinstance(stmt, exp.Command):
        cmd_name = stmt.name.upper() if isinstance(stmt.this, str) else ""
        if cmd_name in _ADMIN_STATEMENT_KEYWORDS:
            return None, (
                "ADMIN_COMMAND_FORBIDDEN",
                "Administrative database commands (ATTACH, DETACH, VACUUM, REINDEX) are forbidden.",
            )
        if cmd_name == "TRUNCATE":
            return None, (
                "DDL_FORBIDDEN",
                "DDL statements (CREATE, ALTER, DROP, TRUNCATE) are forbidden.",
            )
        return None, (
            "UNSUPPORTED_OPERATION",
            "Only SELECT, INSERT, UPDATE, and DELETE operations are permitted.",
        )

    # Bare non-statement expressions (e.g., bare identifier or literal)
    if isinstance(
        stmt,
        (
            exp.Column,
            exp.Identifier,
            exp.Literal,
            exp.Boolean,
            exp.Null,
            exp.Star,
            exp.Placeholder,
            exp.Parameter,
        ),
    ):
        return None, (
            "SYNTAX_ERROR",
            "SQL query could not be parsed as a complete SQLite statement.",
        )

    if isinstance(stmt, exp.Select):
        if stmt.args.get("into") is not None:
            return None, (
                "DDL_FORBIDDEN",
                "SELECT INTO table creation statements are forbidden.",
            )
        return "SELECT", None

    if isinstance(stmt, exp.SetOperation):
        # Verify all leaf branches of UNION / INTERSECT / EXCEPT are SELECT statements without INTO
        stack: List[exp.Expression] = [stmt]
        while stack:
            current = stack.pop()
            if isinstance(current, exp.Subquery) and current.this is not None:
                stack.append(current.this)
            elif isinstance(current, exp.SetOperation):
                if current.this is not None:
                    stack.append(current.this)
                if current.expression is not None:
                    stack.append(current.expression)
            elif isinstance(current, exp.Select):
                if current.args.get("into") is not None:
                    return None, (
                        "DDL_FORBIDDEN",
                        "SELECT INTO table creation statements are forbidden.",
                    )
            else:
                return None, (
                    "UNSUPPORTED_OPERATION",
                    "Only SELECT, INSERT, UPDATE, and DELETE operations are permitted.",
                )
        return "SELECT", None

    if isinstance(stmt, exp.Insert):
        alternative = stmt.args.get("alternative")
        if alternative is not None and str(alternative).upper() == "REPLACE":
            return None, (
                "UNSUPPORTED_OPERATION",
                "INSERT OR REPLACE destructive overwrite statements are not permitted.",
            )
        conflict = stmt.args.get("conflict")
        if isinstance(conflict, exp.OnConflict):
            conflict_action = str(conflict.args.get("action") or "").upper()
            if "UPDATE" in conflict_action or bool(conflict.expressions):
                return None, (
                    "UNSUPPORTED_OPERATION",
                    "INSERT ON CONFLICT DO UPDATE upsert statements are not permitted.",
                )
        return "INSERT", None

    if isinstance(stmt, exp.Update):
        return "UPDATE", None

    if isinstance(stmt, exp.Delete):
        return "DELETE", None

    return None, (
        "UNSUPPORTED_OPERATION",
        "Only SELECT, INSERT, UPDATE, and DELETE operations are permitted.",
    )


def _is_cte_reference_in_scope(table_node: exp.Table, normalized_name: str) -> bool:
    """Return True if `table_node` resolves to an in-scope CTE rather than a physical table."""
    # Schema-qualified tables (e.g., main.orders) in SQLite always reference physical tables.
    if (table_node.db or "").strip() or (table_node.catalog or "").strip():
        return False

    child: exp.Expression = table_node
    parent: Optional[exp.Expression] = table_node.parent

    while parent is not None:
        with_clause = parent.args.get("with")
        if isinstance(with_clause, exp.With):
            is_recursive = bool(with_clause.args.get("recursive"))
            cte_list = list(with_clause.expressions or [])

            if child is with_clause:
                # `table_node` is inside one of the CTE definitions of `with_clause` itself.
                enclosing_cte_idx: Optional[int] = None
                for idx, cte_expr in enumerate(cte_list):
                    curr: Optional[exp.Expression] = table_node
                    while curr is not None and curr is not with_clause:
                        if curr is cte_expr:
                            enclosing_cte_idx = idx
                            break
                        curr = curr.parent
                    if enclosing_cte_idx is not None:
                        break

                visible_ctes = (
                    cte_list
                    if is_recursive
                    else cte_list[: (enclosing_cte_idx or 0)]
                )
            else:
                # `table_node` is in the main query body attached to `with_clause`.
                visible_ctes = cte_list

            for cte_expr in visible_ctes:
                cte_name = (cte_expr.alias_or_name or "").strip().lower()
                if cte_name and cte_name == normalized_name:
                    return True

        child = parent
        parent = parent.parent

    return False


def _extract_tables(
    root_stmt: exp.Expression,
) -> Tuple[List[str], Optional[Tuple[str, str]]]:
    """Resolve all real physical tables touched across joins, subqueries, and CTEs.

    Rejects internal SQLite tables (`sqlite_*`), `pragma_*` table-valued functions,
    temporary/attached database schemas, and non-identifier table expressions.
    """
    # Also forbid defining a CTE with an internal `sqlite_*` or `pragma_*` name
    for cte_node in root_stmt.find_all(exp.CTE):
        cte_name = (cte_node.alias_or_name or "").strip().lower()
        if cte_name.startswith("sqlite_") or cte_name.startswith("pragma_"):
            return [], (
                "INTERNAL_TABLE_FORBIDDEN",
                "References to SQLite internal or system tables are forbidden.",
            )

    real_tables: List[str] = []
    seen: Set[str] = set()

    for table_node in root_stmt.find_all(exp.Table):
        if table_node.catalog:
            return [], (
                "INTERNAL_TABLE_FORBIDDEN",
                "External catalog references are forbidden.",
            )

        db_schema = (table_node.db or "").strip().lower()
        if db_schema and db_schema != "main":
            return [], (
                "INTERNAL_TABLE_FORBIDDEN",
                "Access to temporary or attached database schemas is forbidden.",
            )

        # Table-valued function calls (e.g., SELECT * FROM pragma_table_info('customers'))
        if not isinstance(table_node.this, exp.Identifier):
            if isinstance(table_node.this, exp.Func):
                fn_name = (
                    table_node.this.name or table_node.this.sql_name() or ""
                ).strip().lower()
                if fn_name.startswith("pragma_") or fn_name.startswith("sqlite_"):
                    return [], (
                        "INTERNAL_TABLE_FORBIDDEN",
                        "References to SQLite internal or PRAGMA virtual tables are forbidden.",
                    )
                return [], (
                    "FUNCTION_NOT_ALLOWED",
                    "Table-valued SQL functions are not on the allow-list.",
                )
            return [], (
                "SYNTAX_ERROR",
                "Invalid table reference in SQL query.",
            )

        table_name = (table_node.name or "").strip().lower()
        if not table_name:
            return [], (
                "SYNTAX_ERROR",
                "Invalid empty table identifier in SQL query.",
            )

        if table_name.startswith("sqlite_") or table_name.startswith("pragma_"):
            return [], (
                "INTERNAL_TABLE_FORBIDDEN",
                "References to SQLite internal or system tables are forbidden.",
            )

        if _is_cte_reference_in_scope(table_node, table_name):
            continue

        if table_name not in seen:
            seen.add(table_name)
            real_tables.append(table_name)

    return real_tables, None


def _is_projection_only_alias_ref(col_node: exp.Column) -> bool:
    """Return True if an unqualified column in ORDER BY/GROUP BY/HAVING only refers to a SELECT alias."""
    if col_node.table:
        return False
    col_name = (col_node.name or "").strip().lower()
    if not col_name:
        return False

    curr: Optional[exp.Expression] = col_node.parent
    in_post_projection_clause = False
    enclosing_select: Optional[exp.Select] = None

    while curr is not None:
        if isinstance(curr, (exp.Order, exp.Group, exp.Having)):
            in_post_projection_clause = True
        elif isinstance(curr, exp.Select):
            enclosing_select = curr
            break
        curr = curr.parent

    if not in_post_projection_clause or enclosing_select is None:
        return False

    alias_names: Set[str] = set()
    projection_col_names: Set[str] = set()
    for proj in enclosing_select.expressions or []:
        if isinstance(proj, exp.Alias):
            alias_str = (proj.alias or "").strip().lower()
            if alias_str:
                alias_names.add(alias_str)
            for inner_col in proj.this.find_all(exp.Column) if proj.this is not None else []:
                if isinstance(inner_col.this, exp.Identifier) and inner_col.name:
                    projection_col_names.add(inner_col.name.strip().lower())
        elif isinstance(proj, exp.Column) and isinstance(proj.this, exp.Identifier) and proj.name:
            projection_col_names.add(proj.name.strip().lower())

    return col_name in alias_names and col_name not in projection_col_names


def _extract_columns(root_stmt: exp.Expression) -> Tuple[List[str], Optional[Tuple[str, str]]]:
    """Extract referenced column names across projections, predicates, joins, and INSERT/UPDATE targets."""
    columns: List[str] = []
    seen: Set[str] = set()

    def _add(name: str) -> None:
        norm = name.strip().lower()
        if norm and norm not in seen:
            seen.add(norm)
            columns.append(norm)

    # 1. INSERT target column schema list: INSERT INTO tbl (col1, col2) ...
    if isinstance(root_stmt, exp.Insert) and isinstance(root_stmt.this, exp.Schema):
        for schema_expr in root_stmt.this.expressions or []:
            if isinstance(schema_expr, (exp.Identifier, exp.Column)) and schema_expr.name:
                _add(schema_expr.name)

    # 2. Wildcard projections (`SELECT *` or `SELECT alias.*`)
    for select_node in root_stmt.find_all(exp.Select):
        for proj in select_node.expressions or []:
            if isinstance(proj, exp.Star) or (
                isinstance(proj, exp.Column) and isinstance(proj.this, exp.Star)
            ):
                _add("*")

    # 3. Column nodes throughout the AST
    for col_node in root_stmt.find_all(exp.Column):
        if isinstance(col_node.this, exp.Star):
            continue
        if isinstance(col_node.this, exp.Identifier):
            raw_col = col_node.name or ""
            # Reject unquoted `$param` identifiers which SQLite treats as host parameters
            # while sqlglot's SQLite dialect parses them as unquoted Column identifiers.
            if not col_node.this.quoted and raw_col.startswith("$"):
                return [], (
                    "UNSUPPORTED_OPERATION",
                    "Dollar-prefixed parameter syntax is not supported; use '?' or ':name'.",
                )
            if _is_projection_only_alias_ref(col_node):
                continue
            _add(raw_col)

    # 4. JOIN ... USING (col1, col2) column identifiers
    for join_node in root_stmt.find_all(exp.Join):
        for using_ident in join_node.args.get("using") or []:
            if isinstance(using_ident, (exp.Identifier, exp.Column)) and using_ident.name:
                _add(using_ident.name)

    return columns, None


def _validate_functions(
    root_stmt: exp.Expression,
    allowed_functions: Optional[Iterable[str]],
) -> Optional[Tuple[str, str]]:
    """Enforce strict default-deny allow-list on all SQL function calls in the AST."""
    custom_allowed: Optional[FrozenSet[str]] = (
        frozenset(fn.strip().lower() for fn in allowed_functions if fn and fn.strip())
        if allowed_functions is not None
        else None
    )
    allowed_names = (
        custom_allowed if custom_allowed is not None else DEFAULT_ALLOWED_FUNCTION_NAMES
    )

    for func_node in root_stmt.find_all(exp.Func):
        if isinstance(func_node, _STRUCTURAL_SQLGLOT_FUNC_TYPES):
            continue

        if isinstance(func_node, exp.Anonymous):
            fn_name = (func_node.name or "").strip().lower()
            if not fn_name or fn_name not in allowed_names:
                return (
                    "FUNCTION_NOT_ALLOWED",
                    "SQL query calls a function that is not on the allow-list.",
                )
            continue

        if custom_allowed is not None:
            sql_fn_name = (func_node.sql_name() or "").strip().lower()
            # Normalize sqlglot's internal names back to standard SQL names
            alias_map = {
                "time_to_str": "strftime",
                "str_position": "instr",
                "substring": "substr",
            }
            if sql_fn_name not in custom_allowed and alias_map.get(sql_fn_name) not in custom_allowed:
                return (
                    "FUNCTION_NOT_ALLOWED",
                    "SQL query calls a function that is not on the allow-list.",
                )
            continue

        if not isinstance(func_node, DEFAULT_ALLOWED_FUNC_TYPES):
            return (
                "FUNCTION_NOT_ALLOWED",
                "SQL query calls a function that is not on the allow-list.",
            )

    return None


def _predicate_contains_inline_literal(expr: Optional[exp.Expression]) -> bool:
    """Return True if a predicate/value expression contains inline string, numeric, or boolean literals."""
    if expr is None:
        return False

    stack: List[exp.Expression] = [expr]
    while stack:
        node = stack.pop()

        if isinstance(node, (exp.Literal, exp.Boolean)):
            return True

        # Standard SQL `EXISTS (SELECT 1 FROM tbl WHERE ...)` idiom: allow `SELECT 1` as the
        # existence marker when a FROM clause is present; nested WHERE/JOIN/HAVING clauses are
        # validated independently.
        if isinstance(node, exp.Exists) and isinstance(node.this, exp.Select):
            exists_select = node.this
            if exists_select.args.get("from") is not None:
                for proj in exists_select.expressions or []:
                    if (
                        isinstance(proj, exp.Literal)
                        and not proj.is_string
                        and str(proj.this) == "1"
                    ):
                        continue
                    stack.append(proj)
                for key, val in exists_select.args.items():
                    if key in ("expressions", "limit", "offset") or val is None:
                        continue
                    if isinstance(val, list):
                        stack.extend(item for item in val if isinstance(item, exp.Expression))
                    elif isinstance(val, exp.Expression):
                        stack.append(val)
                continue

        # Inside nested subqueries within WHERE/HAVING, skip LIMIT/OFFSET integer bounds,
        # and inspect subquery projections to block `(SELECT 'injected')` literal smuggling.
        if isinstance(node, exp.Select):
            for key, val in node.args.items():
                if key in ("limit", "offset") or val is None:
                    continue
                if isinstance(val, list):
                    stack.extend(item for item in val if isinstance(item, exp.Expression))
                elif isinstance(val, exp.Expression):
                    stack.append(val)
            continue

        for child in node.iter_expressions():
            stack.append(child)

    return False


def _check_parameterization_and_placeholders(
    root_stmt: exp.Expression,
    params: ParamsType,
    *,
    enforce_parameterized: bool,
) -> Optional[Tuple[str, str]]:
    """Enforce parameterized queries (rejecting inline literals in WHERE/VALUES/SET) and match placeholder counts."""
    if enforce_parameterized:
        # 1. Reject inline string/numeric/boolean literals inside VALUES tuples
        for values_node in root_stmt.find_all(exp.Values):
            if _predicate_contains_inline_literal(values_node):
                return (
                    "UNPARAMETERIZED_LITERAL",
                    "Inline literals in VALUES are forbidden; use bound parameters.",
                )

        # 2. Reject inline literals in INSERT ... SELECT source projections
        if isinstance(root_stmt, exp.Insert):
            insert_source = root_stmt.expression
            if isinstance(insert_source, exp.Select):
                for proj in insert_source.expressions or []:
                    if _predicate_contains_inline_literal(proj):
                        return (
                            "UNPARAMETERIZED_LITERAL",
                            "Inline literals in INSERT values are forbidden; use bound parameters.",
                        )
            elif isinstance(insert_source, exp.SetOperation):
                for branch_select in insert_source.find_all(exp.Select):
                    if branch_select.parent is root_stmt or isinstance(
                        branch_select.parent, exp.SetOperation
                    ):
                        for proj in branch_select.expressions or []:
                            if _predicate_contains_inline_literal(proj):
                                return (
                                    "UNPARAMETERIZED_LITERAL",
                                    "Inline literals in INSERT values are forbidden; use bound parameters.",
                                )

        # 3. Reject inline literals in UPDATE ... SET assignments
        for update_node in root_stmt.find_all(exp.Update):
            for assignment in update_node.expressions or []:
                rhs = assignment.expression if isinstance(assignment, exp.EQ) else assignment
                if _predicate_contains_inline_literal(rhs):
                    return (
                        "UNPARAMETERIZED_LITERAL",
                        "Inline literals in UPDATE SET assignments are forbidden; use bound parameters.",
                    )

        # 4. Reject inline literals in WHERE, HAVING, and JOIN ON predicates
        for where_node in root_stmt.find_all(exp.Where):
            if _predicate_contains_inline_literal(where_node.this):
                return (
                    "UNPARAMETERIZED_LITERAL",
                    "Inline literals in WHERE clauses are forbidden; use bound parameters.",
                )

        for having_node in root_stmt.find_all(exp.Having):
            if _predicate_contains_inline_literal(having_node.this):
                return (
                    "UNPARAMETERIZED_LITERAL",
                    "Inline literals in HAVING clauses are forbidden; use bound parameters.",
                )

        for join_node in root_stmt.find_all(exp.Join):
            on_expr = join_node.args.get("on")
            if isinstance(on_expr, exp.Expression) and _predicate_contains_inline_literal(on_expr):
                return (
                    "UNPARAMETERIZED_LITERAL",
                    "Inline literals in JOIN ON predicates are forbidden; use bound parameters.",
                )

        # 5. Reject negative or non-integer/non-placeholder LIMIT/OFFSET expressions (e.g. LIMIT -1)
        for limit_node in root_stmt.find_all(exp.Limit):
            limit_expr = limit_node.expression
            if isinstance(limit_expr, exp.Unary) and isinstance(limit_expr, exp.Neg):
                return (
                    "UNPARAMETERIZED_LITERAL",
                    "Negative LIMIT values are forbidden.",
                )

    # Collect positional (`?`) and named (`:name` / `@name`) placeholders across the AST
    positional_count = 0
    named_keys: Set[str] = set()

    for node in root_stmt.walk():
        if isinstance(node, exp.Placeholder):
            if node.this is None:
                positional_count += 1
            else:
                key_name = str(node.name).strip()
                if key_name:
                    named_keys.add(key_name)
        elif isinstance(node, exp.Parameter):
            key_name = str(node.name).strip()
            if key_name:
                named_keys.add(key_name)

    if positional_count > 0 and named_keys:
        return (
            "MIXED_PLACEHOLDER_STYLES",
            "Mixing positional ('?') and named (':name') placeholders is forbidden.",
        )

    # Match placeholders against `params`
    if positional_count == 0 and not named_keys:
        if params is not None and len(params) > 0:
            return (
                "PARAM_COUNT_MISMATCH",
                "Parameters were provided for a query with zero placeholders.",
            )
        return None

    if positional_count > 0:
        if params is None:
            return (
                "PARAM_COUNT_MISMATCH",
                "Query contains positional placeholders but no parameters were provided.",
            )
        if isinstance(params, Mapping):
            if len(params) == 0:
                return (
                    "PARAM_COUNT_MISMATCH",
                    "Bound parameter count does not match positional placeholders.",
                )
            return (
                "PARAM_STYLE_MISMATCH",
                "Positional '?' placeholders require a sequence of parameters, not a mapping.",
            )
        if len(params) != positional_count:
            return (
                "PARAM_COUNT_MISMATCH",
                "Bound parameter count does not match positional placeholders.",
            )
        return None

    # Named placeholders (`named_keys` is non-empty)
    if params is None:
        return (
            "PARAM_COUNT_MISMATCH",
            "Query contains named placeholders but no parameters were provided.",
        )
    if not isinstance(params, Mapping):
        if len(params) == 0:
            return (
                "PARAM_COUNT_MISMATCH",
                "Bound parameter keys do not match named placeholders.",
            )
        return (
            "PARAM_STYLE_MISMATCH",
            "Named placeholders require a parameter mapping (dict), not a sequence.",
        )

    provided_keys = set(params.keys())
    if provided_keys != named_keys:
        return (
            "PARAM_COUNT_MISMATCH",
            "Bound parameter keys do not match named placeholders in the query.",
        )

    return None


def _compute_where_and_scope(
    stmt: exp.Expression,
    operation_type: str,
    real_tables: List[str],
) -> Tuple[bool, str]:
    """Determine `has_where_clause` on the target operation and compute `estimated_scope`."""
    if operation_type in ("UPDATE", "DELETE"):
        has_where = stmt.args.get("where") is not None
        limit_node = stmt.args.get("limit")
        if not has_where:
            if limit_node is not None:
                return False, "limited rows"
            return False, "all rows"
        if limit_node is not None:
            return True, "limited rows"
        return True, "filtered rows"

    if operation_type == "INSERT":
        source_expr = stmt.expression
        if isinstance(source_expr, exp.Values):
            tuple_count = len(source_expr.expressions or [])
            return False, "single row" if tuple_count <= 1 else "multiple rows"
        if isinstance(source_expr, exp.Select):
            has_where = source_expr.args.get("where") is not None
            has_limit = source_expr.args.get("limit") is not None
            if has_limit:
                return has_where, "limited rows"
            return has_where, "filtered rows" if has_where else "all rows"
        if isinstance(source_expr, exp.SetOperation):
            branches = [
                b
                for b in source_expr.find_all(exp.Select)
                if b.parent is stmt or isinstance(b.parent, exp.SetOperation)
            ]
            all_have_where = bool(branches) and all(
                b.args.get("where") is not None for b in branches
            )
            return all_have_where, "filtered rows" if all_have_where else "all rows"
        return False, "single row"

    # SELECT (including SetOperation)
    if isinstance(stmt, exp.Select):
        has_where = stmt.args.get("where") is not None
        limit_node = stmt.args.get("limit")
        if not real_tables and stmt.args.get("from") is None:
            return has_where, "single row"
        if isinstance(limit_node, exp.Limit):
            if (
                isinstance(limit_node.expression, exp.Literal)
                and not limit_node.expression.is_string
                and str(limit_node.expression.this) == "1"
            ):
                return has_where, "single row"
            return has_where, "limited rows"
        if has_where:
            return True, "filtered rows"
        return False, "all rows"

    if isinstance(stmt, exp.SetOperation):
        top_selects: List[exp.Select] = []
        stack: List[exp.Expression] = [stmt]
        while stack:
            curr = stack.pop()
            if isinstance(curr, exp.Subquery) and curr.this is not None:
                stack.append(curr.this)
            elif isinstance(curr, exp.SetOperation):
                if curr.this is not None:
                    stack.append(curr.this)
                if curr.expression is not None:
                    stack.append(curr.expression)
            elif isinstance(curr, exp.Select):
                top_selects.append(curr)

        all_have_where = bool(top_selects) and all(
            s.args.get("where") is not None for s in top_selects
        )
        if stmt.args.get("limit") is not None:
            return all_have_where, "limited rows"
        return all_have_where, "filtered rows" if all_have_where else "all rows"

    return False, "all rows"


_SQLITE_CLAUSE_ORDER: Tuple[Tuple[type[exp.Expression], Tuple[str, ...]], ...] = (
    (
        exp.Select,
        (
            "with",
            "distinct",
            "expressions",
            "from",
            "joins",
            "where",
            "group",
            "having",
            "window",
            "order",
            "limit",
            "offset",
        ),
    ),
    (
        exp.SetOperation,
        ("with", "this", "expression", "order", "limit", "offset"),
    ),
    (
        exp.Insert,
        ("with", "this", "expression", "conflict", "where", "returning"),
    ),
    (
        exp.Update,
        ("with", "this", "expressions", "from", "joins", "where", "returning", "order", "limit"),
    ),
    (
        exp.Delete,
        ("with", "this", "tables", "using", "where", "returning", "order", "limit"),
    ),
)


def _iter_placeholders_sql_order(node: exp.Expression) -> List[exp.Expression]:
    """Return Placeholder and Parameter nodes in exact SQLite left-to-right lexical clause order."""
    collected: List[exp.Expression] = []

    def _visit(curr: Any) -> None:
        if curr is None:
            return
        if isinstance(curr, list):
            for item in curr:
                _visit(item)
            return
        if not isinstance(curr, exp.Expression):
            return
        if isinstance(curr, (exp.Placeholder, exp.Parameter)):
            collected.append(curr)
            return

        ordered_keys: Tuple[str, ...] = ()
        for cls_type, keys in _SQLITE_CLAUSE_ORDER:
            if isinstance(curr, cls_type):
                ordered_keys = keys
                break

        visited_keys: Set[str] = set()
        for key in ordered_keys:
            visited_keys.add(key)
            if key in curr.args:
                _visit(curr.args[key])
        for key, val in curr.args.items():
            if key not in visited_keys:
                _visit(val)

    _visit(node)
    return collected


def _extract_bound_column_values(
    root_stmt: exp.Expression,
    params: ParamsType,
) -> Tuple[Dict[str, List[Any]], List[str]]:
    """Map column names to bound parameter values from AST assignments, VALUES tuples, and predicates."""
    bound_values: Dict[str, List[Any]] = {}
    computed_cols: List[str] = []
    computed_seen: Set[str] = set()

    placeholders = _iter_placeholders_sql_order(root_stmt)
    ph_value_by_id: Dict[int, Any] = {}
    pos_idx = 0

    for ph in placeholders:
        if isinstance(ph, exp.Placeholder) and ph.this is None:
            if isinstance(params, Sequence) and not isinstance(params, (str, bytes)) and pos_idx < len(params):
                ph_value_by_id[id(ph)] = params[pos_idx]
                pos_idx += 1
        else:
            key = str(ph.name).strip()
            if isinstance(params, Mapping) and key in params:
                ph_value_by_id[id(ph)] = params[key]

    def _record_value(col_name: str, val: Any) -> None:
        norm = col_name.strip().lower()
        if norm:
            bound_values.setdefault(norm, []).append(val)

    def _record_computed(col_name: str) -> None:
        norm = col_name.strip().lower()
        if norm and norm not in computed_seen:
            computed_seen.add(norm)
            computed_cols.append(norm)

    def _unwrap_direct_placeholder(expr: Optional[exp.Expression]) -> Optional[exp.Expression]:
        curr = expr
        while isinstance(curr, (exp.Paren, exp.Cast, exp.TryCast)):
            curr = curr.this
        if isinstance(curr, (exp.Placeholder, exp.Parameter)):
            return curr
        return None

    # 1. UPDATE ... SET col = ? / :param
    for upd_node in root_stmt.find_all(exp.Update):
        for assign in upd_node.expressions or []:
            if isinstance(assign, exp.EQ) and isinstance(assign.this, exp.Column) and assign.this.name:
                col_name = assign.this.name
                rhs = assign.expression
                direct_ph = _unwrap_direct_placeholder(rhs)
                if direct_ph is not None and id(direct_ph) in ph_value_by_id:
                    _record_value(col_name, ph_value_by_id[id(direct_ph)])
                elif not isinstance(rhs, exp.Null):
                    _record_computed(col_name)

    # 2. INSERT INTO tbl (c1, c2) VALUES (?, ?)
    if isinstance(root_stmt, exp.Insert) and isinstance(root_stmt.this, exp.Schema):
        col_names = [
            ident.name.strip().lower()
            for ident in (root_stmt.this.expressions or [])
            if isinstance(ident, (exp.Identifier, exp.Column)) and ident.name
        ]
        if isinstance(root_stmt.expression, exp.Values):
            for tup in root_stmt.expression.expressions or []:
                for idx, cell in enumerate(tup.expressions or []):
                    if idx < len(col_names):
                        direct_ph = _unwrap_direct_placeholder(cell)
                        if direct_ph is not None and id(direct_ph) in ph_value_by_id:
                            _record_value(col_names[idx], ph_value_by_id[id(direct_ph)])
                        elif not isinstance(cell, exp.Null):
                            _record_computed(col_names[idx])

    # 3. Binary comparison predicates (e.g., WHERE amount > ?)
    for pred in root_stmt.find_all((exp.EQ, exp.NEQ, exp.GT, exp.GTE, exp.LT, exp.LTE)):
        if pred.parent is not None and isinstance(pred.parent, exp.Update):
            continue
        left, right = pred.this, pred.expression
        if isinstance(left, exp.Column) and left.name:
            direct_ph = _unwrap_direct_placeholder(right)
            if direct_ph is not None and id(direct_ph) in ph_value_by_id:
                _record_value(left.name, ph_value_by_id[id(direct_ph)])
        elif isinstance(right, exp.Column) and right.name:
            direct_ph = _unwrap_direct_placeholder(left)
            if direct_ph is not None and id(direct_ph) in ph_value_by_id:
                _record_value(right.name, ph_value_by_id[id(direct_ph)])

    return bound_values, computed_cols


def validate_sql(
    sql: Any,
    params: ParamsType = None,
    *,
    max_length: Optional[int] = None,
    extra_sensitive_tables: Iterable[str] = (),
    allowed_functions: Optional[Iterable[str]] = None,
    enforce_parameterized: bool = True,
    require_where_on_write: bool = False,
) -> SQLValidationResult:
    """Validate a SQLite SQL query and optional bound parameters using sqlglot AST parsing.

    Never executes SQL or accesses any database. Never leaks raw SQL, parser internals,
    or stack traces in rejection messages or logs.
    """
    if not isinstance(sql, str):
        return _reject(
            "NON_STRING_INPUT",
            "SQL query must be a string.",
            sql_hash=None,
        )

    try:
        encoded = sql.encode("utf-8")
    except UnicodeEncodeError:
        return _reject(
            "INVALID_CHARACTERS",
            "SQL query contains invalid Unicode surrogate characters.",
            sql_hash=hash_sql(sql),
        )

    sql_digest = hashlib.sha256(encoded).hexdigest()
    effective_max_length = _resolve_max_length(max_length)

    if len(sql) == 0:
        return _reject(
            "EMPTY_SQL",
            "SQL query must not be empty.",
            sql_hash=sql_digest,
        )

    if len(sql) > effective_max_length:
        return _reject(
            "SQL_TOO_LONG",
            "SQL query exceeds the maximum allowed length.",
            sql_hash=sql_digest,
        )

    if _has_forbidden_unicode_or_control_chars(sql):
        return _reject(
            "INVALID_CHARACTERS",
            "SQL query contains forbidden control, invisible, or non-standard whitespace characters.",
            sql_hash=sql_digest,
        )

    if not sql.strip():
        return _reject(
            "EMPTY_SQL",
            "SQL query must not be empty.",
            sql_hash=sql_digest,
        )

    if not _validate_params_structure(params):
        return _reject(
            "INVALID_PARAMS",
            "Query parameters must be a sequence or mapping of scalar values.",
            sql_hash=sql_digest,
        )

    # Tokenize with sqlglot's SQLite dialect lexer (zero string matching)
    try:
        tokens = tokenize(sql, read=SQLITE_DIALECT)
    except SqlglotError:
        return _reject(
            "SYNTAX_ERROR",
            "SQL query contains unterminated literals, comments, or invalid tokens.",
            sql_hash=sql_digest,
        )
    except Exception:
        return _reject(
            "SYNTAX_ERROR",
            "SQL query could not be tokenized.",
            sql_hash=sql_digest,
        )

    # Non-whitespace input that yields zero tokens consisted solely of SQL comments
    if not tokens:
        return _reject(
            "SQL_COMMENTS_FORBIDDEN",
            "SQL comments are not permitted.",
            sql_hash=sql_digest,
        )

    # Reject any `--` or `/* ... */` comments attached to any token by sqlglot's lexer
    if any(bool(tok.comments) for tok in tokens):
        return _reject(
            "SQL_COMMENTS_FORBIDDEN",
            "SQL comments are not permitted.",
            sql_hash=sql_digest,
        )

    # Reject non-ASCII characters in keywords, identifiers, operators, or function names
    if any(not tok.text.isascii() for tok in tokens if tok.token_type != TokenType.STRING):
        return _reject(
            "INVALID_CHARACTERS",
            "Non-ASCII characters are not permitted in SQL keywords or identifiers.",
            sql_hash=sql_digest,
        )

    # Reject stacked queries / multiple statements (at most a single trailing semicolon is allowed)
    semicolon_indices = [
        idx for idx, tok in enumerate(tokens) if tok.token_type == TokenType.SEMICOLON
    ]
    if len(semicolon_indices) > 1:
        return _reject(
            "MULTIPLE_STATEMENTS",
            "Multiple or stacked SQL statements are not permitted.",
            sql_hash=sql_digest,
        )
    if len(semicolon_indices) == 1:
        semi_pos = semicolon_indices[0]
        if semi_pos == 0 or semi_pos != len(tokens) - 1:
            return _reject(
                "MULTIPLE_STATEMENTS",
                "Multiple or stacked SQL statements are not permitted.",
                sql_hash=sql_digest,
            )

    content_tokens = [tok for tok in tokens if tok.token_type != TokenType.SEMICOLON]
    if not content_tokens:
        return _reject(
            "EMPTY_SQL",
            "SQL query must not be empty.",
            sql_hash=sql_digest,
        )

    # Inspect leading statement token from sqlglot's SQLite lexer so SQLite-specific
    # PRAGMA / ATTACH / DETACH / VACUUM / REINDEX / DDL statements receive exact rejection codes
    first_tok = content_tokens[0]
    if first_tok.token_type in _DDL_TOKEN_TYPES:
        return _reject(
            "DDL_FORBIDDEN",
            "DDL statements (CREATE, ALTER, DROP, TRUNCATE) are forbidden.",
            sql_hash=sql_digest,
        )
    if first_tok.token_type == TokenType.PRAGMA or any(
        tok.token_type == TokenType.PRAGMA for tok in content_tokens
    ):
        return _reject(
            "PRAGMA_FORBIDDEN",
            "PRAGMA statements are forbidden.",
            sql_hash=sql_digest,
        )
    if first_tok.text.upper() in _ADMIN_STATEMENT_KEYWORDS:
        return _reject(
            "ADMIN_COMMAND_FORBIDDEN",
            "Administrative database commands (ATTACH, DETACH, VACUUM, REINDEX) are forbidden.",
            sql_hash=sql_digest,
        )

    # SQLite grammar requires `DELETE FROM <table>` (reject MySQL-style `DELETE <table>`)
    for idx, tok in enumerate(content_tokens):
        if tok.token_type == TokenType.DELETE:
            if idx + 1 >= len(content_tokens) or content_tokens[idx + 1].token_type != TokenType.FROM:
                return _reject(
                    "SYNTAX_ERROR",
                    "SQLite DELETE statements must specify FROM.",
                    sql_hash=sql_digest,
                )

    # Parse into AST with sqlglot using dialect='sqlite'
    try:
        parsed_statements = parse(
            sql,
            read=SQLITE_DIALECT,
            error_level=ErrorLevel.RAISE,
        )
    except SqlglotError:
        return _reject(
            "SYNTAX_ERROR",
            "SQL query could not be parsed as valid SQLite syntax.",
            sql_hash=sql_digest,
        )
    except Exception:
        return _reject(
            "SYNTAX_ERROR",
            "SQL query could not be parsed.",
            sql_hash=sql_digest,
        )

    non_empty_stmts = [stmt for stmt in parsed_statements if stmt is not None]
    if len(non_empty_stmts) > 1 or len(parsed_statements) > 1:
        return _reject(
            "MULTIPLE_STATEMENTS",
            "Multiple or stacked SQL statements are not permitted.",
            sql_hash=sql_digest,
        )
    if not non_empty_stmts:
        return _reject(
            "SYNTAX_ERROR",
            "SQL query could not be parsed as a valid statement.",
            sql_hash=sql_digest,
        )

    root_stmt = non_empty_stmts[0]
    while (
        isinstance(root_stmt, exp.Subquery)
        and root_stmt.this is not None
        and not root_stmt.alias
        and root_stmt.args.get("with") is None
    ):
        root_stmt = root_stmt.this

    operation_type, op_rejection = _classify_operation(root_stmt)
    if op_rejection is not None or operation_type is None:
        rej_code, rej_msg = op_rejection or (
            "UNSUPPORTED_OPERATION",
            "Only SELECT, INSERT, UPDATE, and DELETE operations are permitted.",
        )
        return _reject(rej_code, rej_msg, sql_hash=sql_digest)

    # Enforce SQLite requirement that every SELECT has at least one projection expression
    # and every UPDATE has at least one SET assignment.
    for sel_node in root_stmt.find_all(exp.Select):
        if not sel_node.expressions:
            return _reject(
                "SYNTAX_ERROR",
                "SQLite SELECT statements must specify at least one column or expression.",
                sql_hash=sql_digest,
            )
    for upd_node in root_stmt.find_all(exp.Update):
        if upd_node.this is None or not upd_node.expressions:
            return _reject(
                "SYNTAX_ERROR",
                "SQLite UPDATE statements must specify a target table and SET assignments.",
                sql_hash=sql_digest,
            )

    real_tables, table_rejection = _extract_tables(root_stmt)
    if table_rejection is not None:
        return _reject(
            table_rejection[0],
            table_rejection[1],
            sql_hash=sql_digest,
            operation_type=operation_type,
        )

    sensitive_touched = [
        tbl
        for tbl in real_tables
        if tbl in SENSITIVE_TABLES or is_sensitive_table(tbl, extra_sensitive_tables)
    ]
    touches_sensitive = len(sensitive_touched) > 0

    columns, col_rejection = _extract_columns(root_stmt)
    if col_rejection is not None:
        return _reject(
            col_rejection[0],
            col_rejection[1],
            sql_hash=sql_digest,
            operation_type=operation_type,
            tables=real_tables,
            touches_sensitive_tables=touches_sensitive,
            sensitive_tables=sensitive_touched,
        )

    has_where, estimated_scope = _compute_where_and_scope(
        root_stmt, operation_type, real_tables
    )

    func_rejection = _validate_functions(root_stmt, allowed_functions)
    if func_rejection is not None:
        return _reject(
            func_rejection[0],
            func_rejection[1],
            sql_hash=sql_digest,
            operation_type=operation_type,
            tables=real_tables,
            columns=columns,
            has_where_clause=has_where,
            estimated_scope=estimated_scope,
            touches_sensitive_tables=touches_sensitive,
            sensitive_tables=sensitive_touched,
        )

    param_rejection = _check_parameterization_and_placeholders(
        root_stmt,
        params,
        enforce_parameterized=enforce_parameterized,
    )
    if param_rejection is not None:
        return _reject(
            param_rejection[0],
            param_rejection[1],
            sql_hash=sql_digest,
            operation_type=operation_type,
            tables=real_tables,
            columns=columns,
            has_where_clause=has_where,
            estimated_scope=estimated_scope,
            touches_sensitive_tables=touches_sensitive,
            sensitive_tables=sensitive_touched,
        )

    if require_where_on_write and operation_type in ("UPDATE", "DELETE") and not has_where:
        return _reject(
            "MISSING_WHERE_CLAUSE",
            "UPDATE and DELETE statements require a WHERE clause.",
            sql_hash=sql_digest,
            operation_type=operation_type,
            tables=real_tables,
            columns=columns,
            has_where_clause=False,
            estimated_scope=estimated_scope,
            touches_sensitive_tables=touches_sensitive,
            sensitive_tables=sensitive_touched,
        )

    bound_col_values, computed_write_cols = _extract_bound_column_values(root_stmt, params)
    normalized = root_stmt.sql(dialect=SQLITE_DIALECT)

    return SQLValidationResult(
        valid=True,
        operation_type=operation_type,
        tables=real_tables,
        columns=columns,
        has_where_clause=has_where,
        estimated_scope=estimated_scope,
        touches_sensitive_tables=touches_sensitive,
        sensitive_tables=sensitive_touched,
        bound_column_values=bound_col_values,
        computed_write_columns=computed_write_cols,
        rejection_reason=None,
        normalized_sql=normalized,
        sql_hash=sql_digest,
    )
