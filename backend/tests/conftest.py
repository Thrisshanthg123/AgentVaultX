"""Pytest fixtures ensuring isolated temporary SQLite databases for all tests."""

from collections.abc import Generator
import os
from pathlib import Path
import tempfile

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

# Set safe test environment defaults before importing application modules
_BOOTSTRAP_TMP_DIR = tempfile.mkdtemp(prefix="agentvaultx_test_boot_")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{Path(_BOOTSTRAP_TMP_DIR) / 'boot_meta.db'}")
os.environ.setdefault("DEMO_DATABASE_URL", f"sqlite:///{Path(_BOOTSTRAP_TMP_DIR) / 'boot_demo.db'}")
os.environ.setdefault("SECRET_KEY", "test_only_strong_random_jwt_signing_key_0123456789abcdef")
os.environ.setdefault("JWT_ALGORITHM", "HS256")
os.environ.setdefault("ACCESS_TOKEN_EXPIRE_MINUTES", "60")
os.environ.setdefault("WEBAUTHN_RP_ID", "localhost")
os.environ.setdefault("WEBAUTHN_RP_NAME", "AgentVaultX")
os.environ.setdefault("WEBAUTHN_ORIGIN", "http://localhost:5173")
os.environ.setdefault("DEV_AUTO_LOGIN", "false")
os.environ.setdefault("ENCRYPTION_KEY", "dGVzdF9vbmx5X2Zlcm5ldF9rZXlfMzJfYnl0ZXNfbG9uZ18=")

from app.config import get_settings  # noqa: E402
from app.database import Base, get_meta_engine, get_session_factory, reset_engine_cache  # noqa: E402
from app.main import create_app  # noqa: E402
import app.models  # noqa: F401, E402
from app.security.rate_limit import reset_rate_limit_and_lockout_state  # noqa: E402


@pytest.fixture()
def temp_db_engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[Engine, None, None]:
    """Provide a fresh temporary SQLite metadata database engine per test."""
    meta_db_file = tmp_path / "test_agentvaultx_meta.db"
    demo_db_file = tmp_path / "test_delivery_demo.db"

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{meta_db_file}")
    monkeypatch.setenv("DEMO_DATABASE_URL", f"sqlite:///{demo_db_file}")
    monkeypatch.setenv(
        "SECRET_KEY", "test_only_strong_random_jwt_signing_key_0123456789abcdef"
    )
    monkeypatch.setenv("JWT_ALGORITHM", "HS256")
    monkeypatch.setenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60")
    monkeypatch.setenv("WEBAUTHN_RP_ID", "localhost")
    monkeypatch.setenv("WEBAUTHN_RP_NAME", "AgentVaultX")
    monkeypatch.setenv("WEBAUTHN_ORIGIN", "http://localhost:5173")
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DEV_AUTO_LOGIN", "false")
    monkeypatch.setenv("APPROVAL_EXPIRY_MINUTES", "30")
    monkeypatch.setenv("SANDBOX_TEMP_DIR", str(tmp_path / "sandbox_tmp"))
    monkeypatch.setenv("SANDBOX_TIMEOUT_SECONDS", "5")
    monkeypatch.setenv("KEEP_SIGNED_IN_DAYS", "7")
    # Emergency password login is OFF by default in production; tests that exercise the
    # legacy path run with it enabled, and a dedicated test asserts the disabled behavior.
    monkeypatch.setenv("PASSWORD_LOGIN_ENABLED", "true")
    monkeypatch.setenv("RATE_LIMIT_AUTH", "50/minute")
    monkeypatch.setenv("LOGIN_MAX_FAILED_ATTEMPTS", "5")
    monkeypatch.setenv("LOGIN_LOCKOUT_MINUTES", "15")

    get_settings.cache_clear()
    reset_engine_cache()
    reset_rate_limit_and_lockout_state()

    engine = get_meta_engine()
    Base.metadata.create_all(bind=engine)
    try:
        yield engine
    finally:
        reset_rate_limit_and_lockout_state()
        reset_engine_cache()
        get_settings.cache_clear()


@pytest.fixture()
def db_session(temp_db_engine: Engine) -> Generator[Session, None, None]:
    """Yield a SQLAlchemy Session bound to the temporary test metadata database."""
    session_factory = get_session_factory()
    session = session_factory()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client(temp_db_engine: Engine) -> Generator[TestClient, None, None]:
    """Yield a FastAPI TestClient wired to the isolated temporary test database."""
    app = create_app()
    with TestClient(app, client=("127.0.0.1", 50000)) as test_client:
        yield test_client
