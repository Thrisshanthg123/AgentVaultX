"""Pydantic schemas for AI agent registration and API key lifecycle (/api/agents)."""

from datetime import datetime
import re
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, computed_field, field_validator

_VALID_IDENTIFIER_RE = re.compile(r"^[a-z_][a-z0-9_]{0,63}$")
_VALID_AGENT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

AgentAccessMode = Literal["read_only", "read_write"]


def _validate_agent_name(raw_name: str) -> str:
    cleaned = raw_name.strip()
    if not cleaned:
        raise ValueError("Agent name must not be empty.")
    if not _VALID_AGENT_NAME_RE.fullmatch(cleaned):
        raise ValueError(
            "Agent name may contain only letters, digits, hyphens, underscores, and dots."
        )
    return cleaned


def _validate_table_identifiers(
    tables: List[str], *, allow_wildcard: bool
) -> List[str]:
    cleaned: List[str] = []
    seen = set()
    for raw_tbl in tables:
        if not isinstance(raw_tbl, str):
            raise ValueError("Each table entry must be a string.")
        norm = raw_tbl.strip().lower()
        if not norm:
            raise ValueError("Table name must not be empty.")
        if norm == "*":
            if not allow_wildcard:
                raise ValueError("Wildcard '*' is not allowed in denied_tables.")
        else:
            if norm.startswith("sqlite_") or norm.startswith("pragma_"):
                raise ValueError("SQLite internal or PRAGMA tables cannot be referenced.")
            if not _VALID_IDENTIFIER_RE.fullmatch(norm):
                raise ValueError(f"Invalid table identifier {raw_tbl!r}.")
        if norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    return cleaned


class AgentCreate(BaseModel):
    """Request payload for POST /api/agents (API key is always generated server-side)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=128)
    description: Optional[str] = Field(default=None, max_length=1024)
    access_mode: AgentAccessMode = "read_only"
    allowed_tables: List[str] = Field(default_factory=list)
    denied_tables: List[str] = Field(default_factory=list)
    database_connection_id: Optional[int] = Field(default=None, ge=1)
    is_active: bool = True

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str) -> str:
        return _validate_agent_name(value)

    @field_validator("allowed_tables")
    @classmethod
    def check_allowed_tables(cls, value: List[str]) -> List[str]:
        return _validate_table_identifiers(value, allow_wildcard=True)

    @field_validator("denied_tables")
    @classmethod
    def check_denied_tables(cls, value: List[str]) -> List[str]:
        return _validate_table_identifiers(value, allow_wildcard=False)


class AgentUpdate(BaseModel):
    """Partial update payload for PATCH /api/agents/{id}."""

    model_config = ConfigDict(extra="forbid")

    name: Optional[str] = Field(default=None, min_length=1, max_length=128)
    description: Optional[str] = Field(default=None, max_length=1024)
    access_mode: Optional[AgentAccessMode] = None
    allowed_tables: Optional[List[str]] = None
    denied_tables: Optional[List[str]] = None
    database_connection_id: Optional[int] = Field(default=None, ge=1)
    is_active: Optional[bool] = None
    revoke_key: Optional[bool] = None

    @field_validator("name")
    @classmethod
    def check_optional_name(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return _validate_agent_name(value)

    @field_validator("allowed_tables")
    @classmethod
    def check_optional_allowed_tables(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        if value is None:
            return None
        return _validate_table_identifiers(value, allow_wildcard=True)

    @field_validator("denied_tables")
    @classmethod
    def check_optional_denied_tables(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        if value is None:
            return None
        return _validate_table_identifiers(value, allow_wildcard=False)


class AgentResponse(BaseModel):
    """Public admin response for an Agent — NEVER includes plaintext api_key or api_key_hash."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: Optional[str] = None
    api_key_prefix: str
    access_mode: str
    allowed_tables: List[str]
    denied_tables: List[str]
    database_connection_id: Optional[int] = None
    is_active: bool
    revoked_at: Optional[datetime] = None
    created_by_user_id: Optional[int] = None
    created_at: datetime
    updated_at: datetime

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_key_revoked(self) -> bool:
        return self.revoked_at is not None


class AgentCreatedResponse(AgentResponse):
    """One-time response returned ONLY when creating or rotating an agent's API key."""

    api_key: str


class AgentListResponse(BaseModel):
    """Paginated response for GET /api/agents."""

    items: List[AgentResponse]
    total: int
    skip: int
    limit: int
