"""Pydantic schemas for access-control policy management (/api/policies)."""

from datetime import datetime
import math
import re
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.security.policy_engine import SUPPORTED_THRESHOLD_OPERATORS, VALID_POLICY_EFFECTS
from app.security.sql_validator import ALLOWED_OPERATIONS

_VALID_IDENTIFIER_RE = re.compile(r"^[a-z_][a-z0-9_]{0,63}$")

_ALLOWED_CONDITION_KEYS = frozenset(
    {
        "column",
        "operator",
        "value",
        "column_thresholds",
        "max_amount",
        "amount_gt",
        "amount_gte",
        "amount_lt",
        "amount_lte",
        "require_where",
        "missing_where",
        "touches_sensitive_tables",
        "allow_sensitive_tables",
        "min_tables",
        "max_tables",
    }
)


def _validate_finite_number(val: Any, field_label: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"'{field_label}' must be a finite numeric value.")
    fval = float(val)
    if not math.isfinite(fval):
        raise ValueError(f"'{field_label}' must be finite.")
    return fval


def _validate_operations_list(ops: List[str]) -> List[str]:
    if not ops:
        raise ValueError("allowed_operations must contain at least one SQL operation.")
    cleaned: List[str] = []
    seen = set()
    permitted = set(ALLOWED_OPERATIONS) | {"*"}
    for raw_op in ops:
        if not isinstance(raw_op, str):
            raise ValueError("Each operation must be a string.")
        norm = raw_op.strip().upper()
        if norm not in permitted:
            raise ValueError(
                f"Unsupported SQL operation {raw_op!r}; allowed: SELECT, INSERT, UPDATE, DELETE, *."
            )
        if norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    return cleaned


def _validate_target_tables_list(tables: List[str]) -> List[str]:
    if not tables:
        raise ValueError("target_tables must contain at least one table name or '*'.")
    cleaned: List[str] = []
    seen = set()
    for raw_tbl in tables:
        if not isinstance(raw_tbl, str):
            raise ValueError("Each target table must be a string.")
        norm = raw_tbl.strip().lower()
        if not norm:
            raise ValueError("Table name must not be empty.")
        if norm != "*":
            if norm.startswith("sqlite_") or norm.startswith("pragma_"):
                raise ValueError("SQLite internal or PRAGMA tables cannot be targeted by policies.")
            if not _VALID_IDENTIFIER_RE.fullmatch(norm):
                raise ValueError(f"Invalid table identifier {raw_tbl!r}.")
        if norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    return cleaned


def _validate_policy_conditions(conditions: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(conditions, dict):
        raise ValueError("conditions must be a JSON object.")

    unknown_keys = set(conditions.keys()) - _ALLOWED_CONDITION_KEYS
    if unknown_keys:
        raise ValueError(
            f"Unsupported policy condition key(s): {', '.join(sorted(unknown_keys))}."
        )

    normalized: Dict[str, Any] = {}

    # Validate grouped `{column, operator, value}` tuple
    triplet_keys = {"column", "operator", "value"} & set(conditions.keys())
    if triplet_keys:
        if triplet_keys != {"column", "operator", "value"}:
            raise ValueError(
                "Threshold condition requires 'column', 'operator', and 'value' together."
            )
        col = conditions["column"]
        op = conditions["operator"]
        val = conditions["value"]
        if not isinstance(col, str) or not _VALID_IDENTIFIER_RE.fullmatch(col.strip().lower()):
            raise ValueError("Condition 'column' must be a valid SQL column identifier.")
        if not isinstance(op, str) or op.strip().lower() not in SUPPORTED_THRESHOLD_OPERATORS:
            raise ValueError(
                "Condition 'operator' must be one of: gt, gte, lt, lte, eq."
            )
        num_val = _validate_finite_number(val, "value")
        normalized["column"] = col.strip().lower()
        normalized["operator"] = op.strip().lower()
        normalized["value"] = num_val

    # Validate `column_thresholds`: {col: {op: number}}
    if "column_thresholds" in conditions:
        raw_ct = conditions["column_thresholds"]
        if not isinstance(raw_ct, dict) or not raw_ct:
            raise ValueError("column_thresholds must be a non-empty mapping.")
        cleaned_ct: Dict[str, Dict[str, float]] = {}
        for col_key, op_map in raw_ct.items():
            if not isinstance(col_key, str) or not _VALID_IDENTIFIER_RE.fullmatch(
                col_key.strip().lower()
            ):
                raise ValueError("Invalid column identifier in column_thresholds.")
            if not isinstance(op_map, dict) or not op_map:
                raise ValueError("Each column threshold entry must map operators to numbers.")
            cleaned_ops: Dict[str, float] = {}
            for op_key, thresh_val in op_map.items():
                if (
                    not isinstance(op_key, str)
                    or op_key.strip().lower() not in SUPPORTED_THRESHOLD_OPERATORS
                ):
                    raise ValueError(
                        "Threshold operator in column_thresholds must be gt, gte, lt, lte, or eq."
                    )
                cleaned_ops[op_key.strip().lower()] = _validate_finite_number(
                    thresh_val, f"column_thresholds.{col_key}.{op_key}"
                )
            cleaned_ct[col_key.strip().lower()] = cleaned_ops
        normalized["column_thresholds"] = cleaned_ct

    # Validate non-negative numeric amount shorthands
    for amt_key in ("max_amount", "amount_gt", "amount_gte", "amount_lt", "amount_lte"):
        if amt_key in conditions:
            fval = _validate_finite_number(conditions[amt_key], amt_key)
            if fval < 0:
                raise ValueError(f"'{amt_key}' must be non-negative.")
            normalized[amt_key] = fval

    # Validate boolean flags
    for bool_key in (
        "require_where",
        "missing_where",
        "touches_sensitive_tables",
        "allow_sensitive_tables",
    ):
        if bool_key in conditions:
            if not isinstance(conditions[bool_key], bool):
                raise ValueError(f"'{bool_key}' must be a boolean.")
            normalized[bool_key] = conditions[bool_key]

    # Validate positive integer table count bounds
    for tbl_cnt_key in ("min_tables", "max_tables"):
        if tbl_cnt_key in conditions:
            raw_cnt = conditions[tbl_cnt_key]
            if isinstance(raw_cnt, bool) or not isinstance(raw_cnt, int) or raw_cnt < 1:
                raise ValueError(f"'{tbl_cnt_key}' must be a positive integer.")
            normalized[tbl_cnt_key] = raw_cnt

    if (
        "min_tables" in normalized
        and "max_tables" in normalized
        and normalized["min_tables"] > normalized["max_tables"]
    ):
        raise ValueError("'min_tables' cannot exceed 'max_tables'.")

    return normalized


class PolicyCreate(BaseModel):
    """Payload to create a fine-grained access-control policy."""

    name: str = Field(..., min_length=1, max_length=128)
    description: Optional[str] = Field(default=None, max_length=1000)
    agent_id: Optional[int] = Field(default=None, ge=1)
    database_connection_id: Optional[int] = Field(default=None, ge=1)
    effect: Literal["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]
    priority: int = Field(default=100, ge=1, le=10000)
    allowed_operations: List[str] = Field(..., min_length=1)
    target_tables: List[str] = Field(..., min_length=1)
    conditions: Dict[str, Any] = Field(default_factory=dict)
    is_active: bool = True

    @field_validator("name")
    @classmethod
    def validate_name_not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Policy name must not be blank.")
        return cleaned

    @field_validator("effect", mode="before")
    @classmethod
    def normalize_effect(cls, value: Any) -> Any:
        if isinstance(value, str):
            upper = value.strip().upper()
            if upper in VALID_POLICY_EFFECTS:
                return upper
        return value

    @field_validator("allowed_operations")
    @classmethod
    def validate_ops(cls, ops: List[str]) -> List[str]:
        return _validate_operations_list(ops)

    @field_validator("target_tables")
    @classmethod
    def validate_tables(cls, tables: List[str]) -> List[str]:
        return _validate_target_tables_list(tables)

    @field_validator("conditions")
    @classmethod
    def validate_conditions(cls, conditions: Dict[str, Any]) -> Dict[str, Any]:
        return _validate_policy_conditions(conditions)


class PolicyUpdate(BaseModel):
    """Payload to update an existing access-control policy (`PUT /api/policies/{id}`)."""

    name: Optional[str] = Field(default=None, min_length=1, max_length=128)
    description: Optional[str] = Field(default=None, max_length=1000)
    agent_id: Optional[int] = Field(default=None, ge=1)
    database_connection_id: Optional[int] = Field(default=None, ge=1)
    effect: Optional[Literal["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]] = None
    priority: Optional[int] = Field(default=None, ge=1, le=10000)
    allowed_operations: Optional[List[str]] = None
    target_tables: Optional[List[str]] = None
    conditions: Optional[Dict[str, Any]] = None
    is_active: Optional[bool] = None

    @field_validator("name")
    @classmethod
    def validate_name_not_blank(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Policy name must not be blank.")
        return cleaned

    @field_validator("effect", mode="before")
    @classmethod
    def normalize_effect(cls, value: Any) -> Any:
        if isinstance(value, str):
            upper = value.strip().upper()
            if upper in VALID_POLICY_EFFECTS:
                return upper
        return value

    @field_validator("allowed_operations")
    @classmethod
    def validate_ops(cls, ops: Optional[List[str]]) -> Optional[List[str]]:
        if ops is None:
            return None
        return _validate_operations_list(ops)

    @field_validator("target_tables")
    @classmethod
    def validate_tables(cls, tables: Optional[List[str]]) -> Optional[List[str]]:
        if tables is None:
            return None
        return _validate_target_tables_list(tables)

    @field_validator("conditions")
    @classmethod
    def validate_conditions(
        cls, conditions: Optional[Dict[str, Any]]
    ) -> Optional[Dict[str, Any]]:
        if conditions is None:
            return None
        return _validate_policy_conditions(conditions)


class PolicyResponse(BaseModel):
    """Safe metadata response representing a persisted Policy record."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: Optional[str] = None
    agent_id: Optional[int] = None
    database_connection_id: Optional[int] = None
    effect: str
    priority: int
    allowed_operations: List[str]
    target_tables: List[str]
    conditions: Dict[str, Any]
    is_active: bool
    created_by_user_id: Optional[int] = None
    created_at: datetime
    updated_at: datetime


class PolicyListResponse(BaseModel):
    """Paginated list of access-control policies."""

    items: List[PolicyResponse]
    total: int
    skip: int
    limit: int
