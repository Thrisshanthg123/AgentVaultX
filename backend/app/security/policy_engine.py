"""Default-deny policy evaluation engine for AgentVaultX.

Security properties:
- Strictly DEFAULT DENY: if no active policy explicitly permits every table and operation
  accessed by the query, the decision is BLOCK.
- Evaluates strictly using structured metadata from `SQLValidationResult`, `Agent`,
  `DatabaseConnection`, and `Policy` records — NEVER re-parses SQL with string matching.
- Ordered guardrails:
  1. Agent exists and is active.
  2. Agent API key is not revoked (`revoked_at is None`).
  3. Target database exists, is active, and matches the agent's bound database.
  4. SQL validation result is valid, operation is permitted, and `UPDATE` / `DELETE`
     without a `WHERE` clause (or `"all rows"` scope) is ALWAYS `BLOCK`.
  5. Agent-level `denied_tables` and `allowed_tables` permissions.
  6. Agent-level `access_mode` (`read_only` vs `read_write`) operation check.
  7. Sensitive-table protection (`customers`, `payments`, `drivers`, plus per-DB sensitive tables).
  8. Active policy matching, threshold/condition evaluation, priority ordering, and
     conflict resolution: `BLOCK` beats `REQUIRE_APPROVAL` beats `ALLOW`; higher `priority`
     wins within the same effect; no matching policy -> `BLOCK`.
- Never includes raw or normalized SQL text or secret values in decision reasons.
- Never depends on risk score alone to allow or block an operation.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain_config import SENSITIVE_TABLES, is_sensitive_table
from app.models import Agent, DatabaseConnection, Policy
from app.security.sql_validator import ALLOWED_OPERATIONS, ParamsType, SQLValidationResult

DECISION_ALLOW = "ALLOW"
DECISION_BLOCK = "BLOCK"
DECISION_REQUIRE_APPROVAL = "REQUIRE_APPROVAL"

VALID_POLICY_EFFECTS = frozenset(
    {
        DECISION_ALLOW,
        DECISION_BLOCK,
        DECISION_REQUIRE_APPROVAL,
    }
)

SUPPORTED_THRESHOLD_OPERATORS = frozenset({"gt", "gte", "lt", "lte", "eq"})


@dataclass(frozen=True)
class PolicyEvaluationResult:
    """Outcome of evaluating an agent's validated query against the default-deny policy engine."""

    decision: str
    triggered_policy: Optional[Policy]
    reason: str
    reason_code: str

    @property
    def triggered_policy_id(self) -> Optional[int]:
        return self.triggered_policy.id if self.triggered_policy is not None else None

    @property
    def triggered_policy_name(self) -> Optional[str]:
        return self.triggered_policy.name if self.triggered_policy is not None else None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision,
            "triggered_policy_id": self.triggered_policy_id,
            "triggered_policy_name": self.triggered_policy_name,
            "reason": self.reason,
            "reason_code": self.reason_code,
        }


def _normalize_name_set(values: Optional[Sequence[str]]) -> Set[str]:
    if not values:
        return set()
    return {v.strip().lower() for v in values if isinstance(v, str) and v.strip()}


def _normalize_op_set(values: Optional[Sequence[str]]) -> Set[str]:
    if not values:
        return set()
    return {v.strip().upper() for v in values if isinstance(v, str) and v.strip()}


def _coerce_numeric(val: Any) -> Optional[float]:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    return None


def _compare_threshold(actual: float, operator: str, threshold: float) -> bool:
    op = operator.strip().lower()
    if op == "gt":
        return actual > threshold
    if op == "gte":
        return actual >= threshold
    if op == "lt":
        return actual < threshold
    if op == "lte":
        return actual <= threshold
    if op == "eq":
        return actual == threshold
    return False


def _format_operator_symbol(operator: str) -> str:
    symbols = {
        "gt": ">",
        "gte": ">=",
        "lt": "<",
        "lte": "<=",
        "eq": "==",
    }
    return symbols.get(operator.strip().lower(), operator)


def _extract_threshold_specs(
    conditions: Mapping[str, Any],
) -> List[Tuple[str, str, float]]:
    """Extract normalized `(column_name, operator, threshold_value)` rules from policy conditions."""
    specs: List[Tuple[str, str, float]] = []

    # Form 1: {"column": "amount", "operator": "gt", "value": 100.0}
    raw_col = conditions.get("column")
    raw_op = conditions.get("operator")
    raw_val = conditions.get("value")
    if isinstance(raw_col, str) and raw_col.strip() and isinstance(raw_op, str):
        num_val = _coerce_numeric(raw_val)
        if num_val is not None and raw_op.strip().lower() in SUPPORTED_THRESHOLD_OPERATORS:
            specs.append((raw_col.strip().lower(), raw_op.strip().lower(), num_val))

    # Form 2: {"column_thresholds": {"amount": {"gt": 100.0}}}
    col_thresholds = conditions.get("column_thresholds")
    if isinstance(col_thresholds, Mapping):
        for col_key, op_map in col_thresholds.items():
            if not isinstance(col_key, str) or not col_key.strip() or not isinstance(op_map, Mapping):
                continue
            for op_key, thresh_raw in op_map.items():
                num_val = _coerce_numeric(thresh_raw)
                if (
                    isinstance(op_key, str)
                    and op_key.strip().lower() in SUPPORTED_THRESHOLD_OPERATORS
                    and num_val is not None
                ):
                    specs.append((col_key.strip().lower(), op_key.strip().lower(), num_val))

    # Form 3: Convenience {"max_amount": 100.0} (triggers `gt` on BLOCK/REQUIRE_APPROVAL, `lte` on ALLOW)
    # Handled with explicit `amount_gt` / `amount_lte` if present
    for shorthand_key, (target_col, target_op) in (
        ("amount_gt", ("amount", "gt")),
        ("amount_gte", ("amount", "gte")),
        ("amount_lt", ("amount", "lt")),
        ("amount_lte", ("amount", "lte")),
    ):
        if shorthand_key in conditions:
            num_val = _coerce_numeric(conditions.get(shorthand_key))
            if num_val is not None:
                specs.append((target_col, target_op, num_val))

    return specs


def _resolve_column_candidate_values(
    col_name: str,
    validation_result: SQLValidationResult,
    params: ParamsType,
) -> List[Any]:
    """Retrieve bound parameter values associated with `col_name` from AST metadata or named params."""
    norm_col = col_name.strip().lower()
    if norm_col in validation_result.bound_column_values:
        return list(validation_result.bound_column_values[norm_col])

    # Fallback when unit tests construct SQLValidationResult directly with named dict params
    if isinstance(params, Mapping):
        matched: List[Any] = []
        for k, v in params.items():
            if isinstance(k, str) and k.strip().lower() == norm_col:
                matched.append(v)
        return matched

    return []


def _policy_conditions_match(
    policy: Policy,
    validation_result: SQLValidationResult,
    *,
    touches_sensitive: bool,
    tables: List[str],
    params: ParamsType,
) -> Tuple[bool, Optional[str]]:
    """Evaluate `policy.conditions` against `validation_result` and bound parameters.

    Returns `(matched, detail_note)`.
    """
    conditions: Dict[str, Any] = dict(policy.conditions or {})
    if not conditions:
        return True, None

    effect = (policy.effect or "").strip().upper()

    # 1. WHERE-clause condition checks
    if "require_where" in conditions:
        must_have_where = bool(conditions["require_where"])
        if must_have_where and not validation_result.has_where_clause:
            return False, None
        if not must_have_where and validation_result.has_where_clause:
            return False, None

    if conditions.get("missing_where") is True:
        if validation_result.has_where_clause:
            return False, None

    # 2. Sensitive-table condition check
    if "touches_sensitive_tables" in conditions:
        expected_sens = bool(conditions["touches_sensitive_tables"])
        if touches_sensitive != expected_sens:
            return False, None

    # 3. Table count bounds
    if "min_tables" in conditions:
        min_tbls = _coerce_numeric(conditions["min_tables"])
        if min_tbls is not None and len(tables) < int(min_tbls):
            return False, None

    if "max_tables" in conditions:
        max_tbls = _coerce_numeric(conditions["max_tables"])
        if max_tbls is not None and len(tables) > int(max_tbls):
            return False, None

    # 4. `max_amount` convenience threshold
    specs = _extract_threshold_specs(conditions)
    if "max_amount" in conditions:
        max_amt = _coerce_numeric(conditions["max_amount"])
        if max_amt is not None:
            if effect in (DECISION_BLOCK, DECISION_REQUIRE_APPROVAL):
                specs.append(("amount", "gt", max_amt))
            else:
                specs.append(("amount", "lte", max_amt))

    if not specs:
        return True, None

    computed_cols = _normalize_name_set(validation_result.computed_write_columns)
    detail_notes: List[str] = []

    for col_name, operator, threshold in specs:
        # If a write modifies `col_name` via a computed expression (e.g., `SET amount = amount + ?`),
        # its final value cannot be statically proven below a threshold:
        # - Restrictive policies (`BLOCK` / `REQUIRE_APPROVAL` with `gt`/`gte`) trigger conservatively.
        # - Permissive `ALLOW` policies (`lt`/`lte`) refuse to match conservatively.
        if col_name in computed_cols:
            if effect in (DECISION_BLOCK, DECISION_REQUIRE_APPROVAL) and operator in ("gt", "gte"):
                detail_notes.append(
                    f"column '{col_name}' uses a dynamic expression that may exceed {_format_operator_symbol(operator)} {threshold:g}"
                )
                continue
            if effect == DECISION_ALLOW:
                return False, None

        candidates = _resolve_column_candidate_values(col_name, validation_result, params)
        numeric_candidates = [
            num for val in candidates if (num := _coerce_numeric(val)) is not None
        ]

        if not numeric_candidates:
            # Column was not bound with a numeric value in this query:
            # Restrictive threshold rule (`amount > X`) does not trigger when `amount` is untouched,
            # unless `col_name` was explicitly referenced for write without a verifiable scalar bound.
            if effect in (DECISION_BLOCK, DECISION_REQUIRE_APPROVAL):
                return False, None
            # For an ALLOW policy with an upper cap (`lte`), allow if column is untouched;
            # reject if column was referenced with a non-numeric value.
            if candidates:
                return False, None
            continue

        if effect in (DECISION_BLOCK, DECISION_REQUIRE_APPROVAL):
            # Trigger if ANY bound value for `col_name` satisfies the restrictive condition (e.g., > threshold)
            if any(_compare_threshold(val, operator, threshold) for val in numeric_candidates):
                detail_notes.append(
                    f"column '{col_name}' matched threshold ({_format_operator_symbol(operator)} {threshold:g})"
                )
            else:
                return False, None
        else:
            # For ALLOW, EVERY bound value for `col_name` must satisfy the condition (e.g., <= threshold)
            if all(_compare_threshold(val, operator, threshold) for val in numeric_candidates):
                detail_notes.append(
                    f"column '{col_name}' satisfied threshold ({_format_operator_symbol(operator)} {threshold:g})"
                )
            else:
                return False, None

    return True, ("; ".join(detail_notes) if detail_notes else None)


def _policy_matches_tables_and_op(
    policy: Policy,
    operation: str,
    tables: List[str],
) -> bool:
    """Return True if an active policy applies to `operation` and `tables`."""
    policy_ops = _normalize_op_set(policy.allowed_operations)
    if not policy_ops:
        return False
    if "*" not in policy_ops and operation not in policy_ops:
        return False

    policy_tables = _normalize_name_set(policy.target_tables)
    if not policy_tables:
        return False

    if "*" in policy_tables:
        return True

    effect = (policy.effect or "").strip().upper()
    if effect in (DECISION_BLOCK, DECISION_REQUIRE_APPROVAL):
        # A restrictive rule triggers if ANY table touched by the query matches `target_tables`
        return any(tbl in policy_tables for tbl in tables)

    # An ALLOW policy matches if it covers at least one table touched by the query;
    # full coverage of ALL touched tables is verified across matched policies before granting ALLOW.
    return any(tbl in policy_tables for tbl in tables)


def _policy_sort_key(policy: Policy) -> Tuple[int, int]:
    """Higher priority wins first; lower database ID breaks ties deterministically."""
    prio = int(policy.priority) if policy.priority is not None else 0
    pid = int(policy.id) if policy.id is not None else 0
    return (-prio, pid)


def evaluate_policy(
    *,
    agent: Optional[Agent],
    validation_result: Optional[SQLValidationResult],
    target_database: Optional[DatabaseConnection],
    policies: Sequence[Policy] = (),
    params: ParamsType = None,
) -> PolicyEvaluationResult:
    """Evaluate an agent's validated SQL request against strict ordered default-deny rules."""
    # 1. Agent exists and is active
    if agent is None:
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason="Access denied: agent identity does not exist.",
            reason_code="AGENT_MISSING",
        )

    if not bool(agent.is_active):
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason=f"Access denied: agent '{agent.name}' is inactive.",
            reason_code="AGENT_INACTIVE",
        )

    # 2. API key not revoked
    if agent.revoked_at is not None:
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason=f"Access denied: API key for agent '{agent.name}' has been revoked.",
            reason_code="AGENT_KEY_REVOKED",
        )

    # 3. Target database exists, is active, and is allowed for this agent
    if target_database is None:
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason="Access denied: target database connection does not exist.",
            reason_code="DATABASE_MISSING",
        )

    if not bool(target_database.is_active):
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason=f"Access denied: target database '{target_database.name}' is inactive.",
            reason_code="DATABASE_INACTIVE",
        )

    if (
        agent.database_connection_id is None
        or target_database.id is None
        or agent.database_connection_id != target_database.id
    ):
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason=(
                f"Access denied: agent '{agent.name}' is not authorized for "
                f"database '{target_database.name}'."
            ),
            reason_code="DATABASE_NOT_ALLOWED",
        )

    # 4. Validated SQL result & hard unbounded-write guardrail
    if validation_result is None or not validation_result.valid or not validation_result.operation_type:
        safe_detail = (
            validation_result.rejection_message
            if validation_result is not None and validation_result.rejection_message
            else "SQL query failed validation."
        )
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason=f"Access denied: {safe_detail}",
            reason_code="INVALID_SQL",
        )

    operation = validation_result.operation_type.strip().upper()
    if operation not in ALLOWED_OPERATIONS:
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason=f"Access denied: operation '{operation}' is not permitted.",
            reason_code="OPERATION_NOT_ALLOWED",
        )

    # Hard invariant: UPDATE or DELETE without a WHERE clause is ALWAYS BLOCK
    if operation in ("UPDATE", "DELETE") and (
        not validation_result.has_where_clause
        or validation_result.estimated_scope == "all rows"
    ):
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason=f"Access denied: {operation} without a WHERE clause is always blocked.",
            reason_code="UNBOUNDED_WRITE_BLOCKED",
        )

    tables = [t.strip().lower() for t in validation_result.tables if t and t.strip()]
    if not tables:
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason="Access denied: query does not reference any permitted target table.",
            reason_code="NO_TARGET_TABLE",
        )

    # 5. Agent table permissions (`denied_tables` beats `allowed_tables`; empty `allowed_tables` denies all)
    agent_denied = _normalize_name_set(agent.denied_tables)
    if "*" in agent_denied:
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason=f"Access denied: all tables are denied for agent '{agent.name}'.",
            reason_code="AGENT_TABLE_DENIED",
        )

    explicitly_denied = [tbl for tbl in tables if tbl in agent_denied]
    if explicitly_denied:
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason=(
                f"Access denied: agent '{agent.name}' is explicitly denied access to "
                f"table(s): {', '.join(explicitly_denied)}."
            ),
            reason_code="AGENT_TABLE_DENIED",
        )

    agent_allowed = _normalize_name_set(agent.allowed_tables)
    if not agent_allowed:
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason=f"Access denied: agent '{agent.name}' has no allowed tables.",
            reason_code="AGENT_TABLE_NOT_ALLOWED",
        )

    if "*" not in agent_allowed:
        not_allowed = [tbl for tbl in tables if tbl not in agent_allowed]
        if not_allowed:
            return PolicyEvaluationResult(
                decision=DECISION_BLOCK,
                triggered_policy=None,
                reason=(
                    f"Access denied: agent '{agent.name}' is not permitted to access "
                    f"table(s): {', '.join(not_allowed)}."
                ),
                reason_code="AGENT_TABLE_NOT_ALLOWED",
            )

    # 6. Agent operation mode (`read_only` vs `read_write`)
    access_mode = (agent.access_mode or "").strip().lower()
    if access_mode == "read_only" and operation != "SELECT":
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason=(
                f"Access denied: agent '{agent.name}' is configured as read_only "
                f"and cannot execute {operation}."
            ),
            reason_code="AGENT_ACCESS_MODE_DENIED",
        )
    if access_mode not in ("read_only", "read_write"):
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=None,
            reason=f"Access denied: agent '{agent.name}' has an unrecognized access_mode.",
            reason_code="AGENT_ACCESS_MODE_DENIED",
        )

    # 7. Determine sensitive tables accessed (central SENSITIVE_TABLES + per-DB sensitive_tables)
    db_sensitive_list = list(target_database.sensitive_tables or [])
    sensitive_touched = [
        tbl
        for tbl in tables
        if tbl in SENSITIVE_TABLES or is_sensitive_table(tbl, db_sensitive_list)
    ]
    touches_sensitive = bool(validation_result.touches_sensitive_tables or sensitive_touched)

    # Wildcard "*" in `agent.allowed_tables` never implicitly grants access to sensitive tables
    if touches_sensitive and "*" in agent_allowed:
        unlisted_sensitive = [st for st in sensitive_touched if st not in agent_allowed]
        if unlisted_sensitive:
            return PolicyEvaluationResult(
                decision=DECISION_BLOCK,
                triggered_policy=None,
                reason=(
                    f"Access denied: sensitive table(s) ({', '.join(unlisted_sensitive)}) "
                    "require explicit table authorization."
                ),
                reason_code="SENSITIVE_TABLE_DENIED",
            )

    # 8. Filter active policies in scope for `(agent, target_database)` and match rules
    matching_block: List[Tuple[Policy, Optional[str]]] = []
    matching_approval: List[Tuple[Policy, Optional[str]]] = []
    matching_allow: List[Tuple[Policy, Optional[str]]] = []

    for policy in policies:
        if not bool(policy.is_active):
            continue
        if policy.agent_id is not None and policy.agent_id != agent.id:
            continue
        if (
            policy.database_connection_id is not None
            and policy.database_connection_id != target_database.id
        ):
            continue

        effect = (policy.effect or "").strip().upper()
        if effect not in VALID_POLICY_EFFECTS:
            continue

        if not _policy_matches_tables_and_op(policy, operation, tables):
            continue

        cond_matched, cond_note = _policy_conditions_match(
            policy,
            validation_result,
            touches_sensitive=touches_sensitive,
            tables=tables,
            params=params,
        )
        if not cond_matched:
            continue

        if effect == DECISION_BLOCK:
            matching_block.append((policy, cond_note))
        elif effect == DECISION_REQUIRE_APPROVAL:
            matching_approval.append((policy, cond_note))
        elif effect == DECISION_ALLOW:
            matching_allow.append((policy, cond_note))

    # Sort each effect bucket by highest priority first, then lowest policy id
    matching_block.sort(key=lambda pair: _policy_sort_key(pair[0]))
    matching_approval.sort(key=lambda pair: _policy_sort_key(pair[0]))
    matching_allow.sort(key=lambda pair: _policy_sort_key(pair[0]))

    # Conflict resolution rule 1: BLOCK always beats REQUIRE_APPROVAL and ALLOW
    if matching_block:
        winner, note = matching_block[0]
        detail_suffix = f" ({note})" if note else ""
        return PolicyEvaluationResult(
            decision=DECISION_BLOCK,
            triggered_policy=winner,
            reason=(
                f"Blocked by policy '{winner.name}' (priority {winner.priority}) "
                f"for {operation} on {', '.join(tables)}{detail_suffix}."
            ),
            reason_code="POLICY_BLOCK",
        )

    # Sensitive-table check on positive (`REQUIRE_APPROVAL` / `ALLOW`) policies:
    # Sensitive tables cannot be unlocked merely by a wildcard `target_tables=["*"]` policy unless
    # the policy explicitly names the sensitive table or sets `allow_sensitive_tables=True`.
    if sensitive_touched:
        positive_policies = [p for p, _ in matching_approval] + [p for p, _ in matching_allow]
        for sens_tbl in sensitive_touched:
            explicitly_covered = any(
                sens_tbl in _normalize_name_set(pol.target_tables)
                or (
                    "*" in _normalize_name_set(pol.target_tables)
                    and bool((pol.conditions or {}).get("allow_sensitive_tables"))
                )
                for pol in positive_policies
            )
            if not explicitly_covered:
                return PolicyEvaluationResult(
                    decision=DECISION_BLOCK,
                    triggered_policy=None,
                    reason=(
                        f"Access denied: sensitive table '{sens_tbl}' is protected by "
                        "default-deny policy."
                    ),
                    reason_code="SENSITIVE_TABLE_DENIED",
                )

    # Default-deny table coverage check: EVERY table accessed by the query must be covered
    # by at least one matched ALLOW or REQUIRE_APPROVAL policy.
    positive_table_coverage: Set[str] = set()
    has_wildcard_positive = False
    for pol, _ in matching_approval + matching_allow:
        ptbls = _normalize_name_set(pol.target_tables)
        if "*" in ptbls:
            has_wildcard_positive = True
        positive_table_coverage.update(ptbls)

    if not has_wildcard_positive:
        uncovered = [tbl for tbl in tables if tbl not in positive_table_coverage]
        if uncovered:
            return PolicyEvaluationResult(
                decision=DECISION_BLOCK,
                triggered_policy=None,
                reason=(
                    f"Access denied by default-deny policy: no active policy permits "
                    f"{operation} on table(s): {', '.join(uncovered)}."
                ),
                reason_code="DEFAULT_DENY_NO_POLICY",
            )

    # Conflict resolution rule 2: REQUIRE_APPROVAL beats ALLOW
    if matching_approval:
        winner, note = matching_approval[0]
        detail_suffix = f": {note}" if note else ""
        return PolicyEvaluationResult(
            decision=DECISION_REQUIRE_APPROVAL,
            triggered_policy=winner,
            reason=(
                f"Administrator approval required by policy '{winner.name}' "
                f"(priority {winner.priority}) for {operation} on {', '.join(tables)}{detail_suffix}."
            ),
            reason_code="POLICY_REQUIRE_APPROVAL",
        )

    # Conflict resolution rule 3: ALLOW (only when matched and all tables covered)
    if matching_allow:
        winner, note = matching_allow[0]
        detail_suffix = f" ({note})" if note else ""
        return PolicyEvaluationResult(
            decision=DECISION_ALLOW,
            triggered_policy=winner,
            reason=(
                f"Allowed by policy '{winner.name}' (priority {winner.priority}) "
                f"for {operation} on {', '.join(tables)}{detail_suffix}."
            ),
            reason_code="POLICY_ALLOW",
        )

    # Default deny when no policy matched
    return PolicyEvaluationResult(
        decision=DECISION_BLOCK,
        triggered_policy=None,
        reason=(
            f"Access denied by default-deny policy: no matching policy permits "
            f"{operation} on {', '.join(tables)}."
        ),
        reason_code="DEFAULT_DENY_NO_POLICY",
    )


def evaluate_agent_query_policy(
    db: Session,
    *,
    agent: Optional[Agent],
    validation_result: Optional[SQLValidationResult],
    target_database: Optional[DatabaseConnection],
    params: ParamsType = None,
) -> PolicyEvaluationResult:
    """Load active policies from the metadata DB and run default-deny policy evaluation."""
    active_policies = (
        db.execute(select(Policy).where(Policy.is_active.is_(True)))
        .scalars()
        .all()
    )
    return evaluate_policy(
        agent=agent,
        validation_result=validation_result,
        target_database=target_database,
        policies=active_policies,
        params=params,
    )
