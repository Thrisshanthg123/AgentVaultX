"""Pydantic schemas for target database connection management (/api/databases).

Connection URLs and credentials are accepted only on creation/test inputs and are
NEVER included in any response model.
"""

from datetime import datetime
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class DatabaseConnectionCreate(BaseModel):
    """Payload to register a protected target database connection."""

    name: str = Field(..., min_length=1, max_length=128)
    description: Optional[str] = Field(default=None, max_length=1000)
    database_type: Literal["sqlite", "postgresql"] = "sqlite"
    connection_url: str = Field(..., min_length=8, max_length=2048)
    sensitive_tables: List[str] = Field(default_factory=list)

    @field_validator("sensitive_tables")
    @classmethod
    def normalize_table_names(cls, tables: List[str]) -> List[str]:
        cleaned = []
        seen = set()
        for tbl in tables:
            norm = tbl.strip().lower()
            if norm and norm not in seen:
                seen.add(norm)
                cleaned.append(norm)
        return cleaned


class DatabaseConnectionTestRequest(BaseModel):
    """Payload for POST /api/databases/test (either saved ID or ad-hoc URL)."""

    database_connection_id: Optional[int] = Field(default=None, ge=1)
    database_type: Optional[Literal["sqlite", "postgresql"]] = None
    connection_url: Optional[str] = Field(default=None, max_length=2048)


class DatabaseConnectionResponse(BaseModel):
    """Safe metadata response for a registered database (never includes connection URLs)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: Optional[str] = None
    database_type: str
    sensitive_tables: List[str]
    is_active: bool
    created_by_user_id: Optional[int] = None
    created_at: datetime
    updated_at: datetime


class DatabaseConnectionListResponse(BaseModel):
    """Paginated list of registered database connections."""

    items: List[DatabaseConnectionResponse]
    total: int
    skip: int
    limit: int


class DatabaseConnectionTestResponse(BaseModel):
    """Safe connectivity probe result (never exposes credentials or stack traces)."""

    reachable: bool
    database_type: str
    tables_detected: List[str]
    message: str
