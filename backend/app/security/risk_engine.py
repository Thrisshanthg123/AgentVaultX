"""Transparent, deterministic rule-based risk scoring engine for AgentVaultX.

Design & security invariants:
- Explicitly rule-based (0 to 100 additive points clamped to [0, 100]) — NOT machine
  learning, statistical inference, or behavioral anomaly scoring.
- Time-of-day / "unusual hour" heuristics are intentionally excluded so identical queries
  always receive identical, reproducible risk scores.
- Evaluates strictly from `SQLValidationResult` and central sensitive-table configuration;
  never re-parses SQL with string matching and never accesses any database.
- Advisory explainability layer: policy enforcement (`ALLOW` / `BLOCK` / `REQUIRE_APPROVAL`)
  is governed by `policy_engine.py` and NEVER depends solely on the risk score.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List

from app.domain_config import SENSITIVE_TABLES, is_sensitive_table
from app.security.sql_validator import SQLValidationResult

RISK_CATEGORY_LOW = "LOW"
RISK_CATEGORY_MEDIUM = "MEDIUM"
RISK_CATEGORY_HIGH = "HIGH"
RISK_CATEGORY_CRITICAL = "CRITICAL"

VALID_RISK_CATEGORIES: FrozenSet[str] = frozenset(
    {
        RISK_CATEGORY_LOW,
        RISK_CATEGORY_MEDIUM,
        RISK_CATEGORY_HIGH,
        RISK_CATEGORY_CRITICAL,
    }
)

# Category score thresholds (inclusive ranges: 0-24 LOW, 25-49 MEDIUM, 50-74 HIGH, 75-100 CRITICAL)
MEDIUM_RISK_MIN_SCORE = 25
HIGH_RISK_MIN_SCORE = 50
CRITICAL_RISK_MIN_SCORE = 75
MAX_RISK_SCORE = 100

MANY_TABLES_JOIN_THRESHOLD = 3

# Transparent, documented point table for each deterministic risk rule
RISK_RULE_POINTS: Dict[str, int] = {
    "INVALID_SQL": 50,
    "SENSITIVE_TABLE_TOUCHED": 30,
    "WRITE_OPERATION": 25,
    "DESTRUCTIVE_DELETE": 15,
    "NO_WHERE_CLAUSE": 20,
    "LARGE_SCOPE": 20,
    "UNBOUNDED_WRITE": 15,
    "MANY_TABLES_JOINED": 15,
}


@dataclass(frozen=True)
class TriggeredRiskRule:
    """Single deterministic rule that contributed points to a query's risk score."""

    name: str
    points: int
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "points": self.points,
            "description": self.description,
        }


@dataclass(frozen=True)
class RiskAssessmentResult:
    """Explainable rule-based risk score (0-100), category, triggered rules, and plain-language summary."""

    score: int
    category: str
    triggered_rules: List[TriggeredRiskRule] = field(default_factory=list)
    explanation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "category": self.category,
            "triggered_rules": [rule.to_dict() for rule in self.triggered_rules],
            "explanation": self.explanation,
        }


def classify_risk_category(score: int) -> str:
    """Map an integer score in [0, 100] to LOW / MEDIUM / HIGH / CRITICAL."""
    clamped = max(0, min(int(score), MAX_RISK_SCORE))
    if clamped >= CRITICAL_RISK_MIN_SCORE:
        return RISK_CATEGORY_CRITICAL
    if clamped >= HIGH_RISK_MIN_SCORE:
        return RISK_CATEGORY_HIGH
    if clamped >= MEDIUM_RISK_MIN_SCORE:
        return RISK_CATEGORY_MEDIUM
    return RISK_CATEGORY_LOW


def assess_risk(
    validation_result: SQLValidationResult,
    *,
    extra_sensitive_tables: Iterable[str] = (),
) -> RiskAssessmentResult:
    """Compute a deterministic 0-100 rule-based risk score and plain-language explanation."""
    triggered: List[TriggeredRiskRule] = []

    if not validation_result.valid or not validation_result.operation_type:
        pts = RISK_RULE_POINTS["INVALID_SQL"]
        triggered.append(
            TriggeredRiskRule(
                name="INVALID_SQL",
                points=pts,
                description="Query failed static SQL validation.",
            )
        )
        score = min(pts, MAX_RISK_SCORE)
        category = classify_risk_category(score)
        explanation = (
            f"Rule-based risk score is {score}/100 ({category}): "
            "query failed static SQL validation (+50 pts)."
        )
        return RiskAssessmentResult(
            score=score,
            category=category,
            triggered_rules=triggered,
            explanation=explanation,
        )

    operation = validation_result.operation_type.strip().upper()
    tables = [t.strip().lower() for t in validation_result.tables if t and t.strip()]

    sensitive_touched = [
        tbl
        for tbl in tables
        if tbl in SENSITIVE_TABLES or is_sensitive_table(tbl, extra_sensitive_tables)
    ]
    touches_sensitive = bool(validation_result.touches_sensitive_tables or sensitive_touched)

    # Rule 1: Sensitive table touched (`customers`, `payments`, `drivers`, or DB-configured)
    if touches_sensitive:
        pts = RISK_RULE_POINTS["SENSITIVE_TABLE_TOUCHED"]
        tbl_label = ", ".join(sensitive_touched) if sensitive_touched else "sensitive data"
        triggered.append(
            TriggeredRiskRule(
                name="SENSITIVE_TABLE_TOUCHED",
                points=pts,
                description=f"Query accesses sensitive table(s): {tbl_label}.",
            )
        )

    # Rule 2: Write operation (`INSERT`, `UPDATE`, `DELETE`)
    is_write = operation in ("INSERT", "UPDATE", "DELETE")
    if is_write:
        pts = RISK_RULE_POINTS["WRITE_OPERATION"]
        triggered.append(
            TriggeredRiskRule(
                name="WRITE_OPERATION",
                points=pts,
                description=f"Query performs a data-modifying {operation} operation.",
            )
        )

    # Rule 3: Destructive `DELETE` operation
    if operation == "DELETE":
        pts = RISK_RULE_POINTS["DESTRUCTIVE_DELETE"]
        triggered.append(
            TriggeredRiskRule(
                name="DESTRUCTIVE_DELETE",
                points=pts,
                description="Query permanently deletes rows via DELETE.",
            )
        )

    # Rule 4: Missing WHERE clause on `SELECT`, `UPDATE`, or `DELETE`
    if operation in ("SELECT", "UPDATE", "DELETE") and not validation_result.has_where_clause:
        pts = RISK_RULE_POINTS["NO_WHERE_CLAUSE"]
        triggered.append(
            TriggeredRiskRule(
                name="NO_WHERE_CLAUSE",
                points=pts,
                description=f"{operation} query has no WHERE filter clause.",
            )
        )

    # Rule 5: Large estimated scope (`"all rows"` or `"multiple rows"`)
    scope = (validation_result.estimated_scope or "").strip().lower()
    if scope in ("all rows", "multiple rows"):
        pts = RISK_RULE_POINTS["LARGE_SCOPE"]
        triggered.append(
            TriggeredRiskRule(
                name="LARGE_SCOPE",
                points=pts,
                description=f"Estimated query scope is '{scope}'.",
            )
        )

    # Rule 6: Unbounded write (`UPDATE` or `DELETE` affecting all rows without `WHERE`)
    if operation in ("UPDATE", "DELETE") and (
        not validation_result.has_where_clause or scope == "all rows"
    ):
        pts = RISK_RULE_POINTS["UNBOUNDED_WRITE"]
        triggered.append(
            TriggeredRiskRule(
                name="UNBOUNDED_WRITE",
                points=pts,
                description=f"Unfiltered {operation} targets every row in the table.",
            )
        )

    # Rule 7: Many tables joined / accessed in a single statement (>= 3 distinct tables)
    if len(tables) >= MANY_TABLES_JOIN_THRESHOLD:
        pts = RISK_RULE_POINTS["MANY_TABLES_JOINED"]
        triggered.append(
            TriggeredRiskRule(
                name="MANY_TABLES_JOINED",
                points=pts,
                description=f"Query spans {len(tables)} tables in a single statement.",
            )
        )

    raw_total = sum(rule.points for rule in triggered)
    score = max(0, min(raw_total, MAX_RISK_SCORE))
    category = classify_risk_category(score)

    if not triggered:
        explanation = (
            f"Rule-based risk score is {score}/100 ({category}): "
            f"filtered {operation} on non-sensitive table(s) triggered no risk rules."
        )
    else:
        parts = [f"{rule.name} (+{rule.points}): {rule.description}" for rule in triggered]
        clamp_note = f" (capped at {MAX_RISK_SCORE} from {raw_total})" if raw_total > MAX_RISK_SCORE else ""
        explanation = (
            f"Rule-based risk score is {score}/100 ({category}){clamp_note}. "
            f"Triggered rules: {' '.join(parts)}"
        )

    return RiskAssessmentResult(
        score=score,
        category=category,
        triggered_rules=triggered,
        explanation=explanation,
    )
