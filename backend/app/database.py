"""Database engine, session factory, and declarative base for AgentVaultX.

Uses the abstract database adapter layer in app.utils.db_adapter so no
SQLite-specific logic resides in this module.
"""

from collections.abc import Generator
from typing import Optional

from sqlalchemy import Engine, MetaData, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings
from app.utils.db_adapter import get_database_adapter

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Base declarative class for all AgentVaultX metadata SQLAlchemy models."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def build_engine(database_url: str, *, echo: bool = False) -> Engine:
    """Create a SQLAlchemy Engine configured through the dialect adapter."""
    adapter = get_database_adapter(database_url)
    adapter.prepare_storage(database_url)
    connect_args = adapter.get_connect_args(database_url)
    engine = create_engine(
        database_url,
        connect_args=connect_args,
        echo=echo,
        future=True,
    )
    adapter.register_engine_events(engine)
    return engine


_meta_engine: Optional[Engine] = None
_MetaSessionLocal: Optional[sessionmaker[Session]] = None


def get_meta_engine() -> Engine:
    """Return or initialize the singleton metadata database engine."""
    global _meta_engine, _MetaSessionLocal
    if _meta_engine is None:
        settings = get_settings()
        _meta_engine = build_engine(settings.DATABASE_URL, echo=settings.DEBUG)
        _MetaSessionLocal = sessionmaker(
            bind=_meta_engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )
    return _meta_engine


def get_session_factory() -> sessionmaker[Session]:
    """Return the session factory bound to the metadata database engine."""
    global _MetaSessionLocal
    if _MetaSessionLocal is None:
        get_meta_engine()
    assert _MetaSessionLocal is not None
    return _MetaSessionLocal


def reset_engine_cache() -> None:
    """Dispose and clear cached engine/sessionmaker (useful in isolated tests)."""
    global _meta_engine, _MetaSessionLocal
    if _meta_engine is not None:
        _meta_engine.dispose()
    _meta_engine = None
    _MetaSessionLocal = None


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a metadata database session."""
    session_factory = get_session_factory()
    db = session_factory()
    try:
        yield db
    finally:
        db.close()
