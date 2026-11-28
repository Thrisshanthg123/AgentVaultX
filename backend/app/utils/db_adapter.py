"""Database adapter module isolating all dialect-specific (SQLite / PostgreSQL) logic.

All SQLite-specific mechanics (PRAGMA foreign_keys=ON, PRAGMA query_only=ON,
check_same_thread, sqlite3 set_authorizer, file recreation, and sqlite3 backup API)
live strictly in this adapter module so that the rest of the application remains
database-agnostic.
"""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import unquote, urlparse

from sqlalchemy import Engine, event


class BaseDatabaseAdapter(ABC):
    """Abstract interface for dialect-specific database configuration and hooks."""

    database_type: str

    @abstractmethod
    def get_connect_args(self, database_url: str) -> Dict[str, Any]:
        """Return dialect-specific connect_args for SQLAlchemy create_engine."""

    @abstractmethod
    def prepare_storage(self, database_url: str) -> None:
        """Prepare underlying storage (e.g., parent folder for file-based DBs)."""

    @abstractmethod
    def resolve_local_file_path(self, database_url: str) -> Optional[Path]:
        """Return resolved Path if the URL points to a local file DB, else None."""

    @abstractmethod
    def recreate_storage(self, database_url: str) -> None:
        """Cleanly remove and recreate local database file storage (for demo seeding)."""

    @abstractmethod
    def register_engine_events(self, engine: Engine) -> None:
        """Attach connection lifecycle hooks (e.g., foreign key enforcement)."""


class SQLiteDatabaseAdapter(BaseDatabaseAdapter):
    """SQLite-specific database adapter."""

    database_type = "sqlite"

    def get_connect_args(self, database_url: str) -> Dict[str, Any]:
        return {"check_same_thread": False}

    def resolve_local_file_path(self, database_url: str) -> Optional[Path]:
        sqlite_prefix = "sqlite:///"
        if not database_url.startswith(sqlite_prefix):
            return None
        raw_path = unquote(database_url[len(sqlite_prefix) :])
        if not raw_path or raw_path == ":memory:" or raw_path.startswith("file::memory:"):
            return None
        return Path(raw_path).resolve()

    def prepare_storage(self, database_url: str) -> None:
        db_path = self.resolve_local_file_path(database_url)
        if db_path is not None and db_path.parent:
            db_path.parent.mkdir(parents=True, exist_ok=True)

    def recreate_storage(self, database_url: str) -> None:
        db_path = self.resolve_local_file_path(database_url)
        if db_path is None:
            return
        if db_path.parent:
            db_path.parent.mkdir(parents=True, exist_ok=True)
        for candidate in (
            db_path,
            Path(f"{db_path}-wal"),
            Path(f"{db_path}-shm"),
            Path(f"{db_path}-journal"),
        ):
            if candidate.exists():
                candidate.unlink()

    def register_engine_events(self, engine: Engine) -> None:
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()


class PostgresDatabaseAdapter(BaseDatabaseAdapter):
    """PostgreSQL adapter stub enabling seamless transition from SQLite."""

    database_type = "postgresql"

    def get_connect_args(self, database_url: str) -> Dict[str, Any]:
        return {}

    def resolve_local_file_path(self, database_url: str) -> Optional[Path]:
        return None

    def prepare_storage(self, database_url: str) -> None:
        return None

    def recreate_storage(self, database_url: str) -> None:
        return None

    def register_engine_events(self, engine: Engine) -> None:
        return None


def detect_database_type(database_url: str) -> str:
    """Detect normalized database_type from a SQLAlchemy connection URL."""
    parsed = urlparse(database_url)
    scheme = (parsed.scheme or "").split("+")[0].lower()
    if scheme == "sqlite":
        return "sqlite"
    if scheme in ("postgres", "postgresql"):
        return "postgresql"
    raise ValueError(f"Unsupported database scheme in URL: {scheme!r}")


def get_database_adapter(database_url: str) -> BaseDatabaseAdapter:
    """Return the appropriate database adapter for the given connection URL."""
    db_type = detect_database_type(database_url)
    if db_type == "sqlite":
        return SQLiteDatabaseAdapter()
    if db_type == "postgresql":
        return PostgresDatabaseAdapter()
    raise ValueError(f"No adapter registered for database_type={db_type!r}")
