"""Phase 1 test suite covering App & Config, Database Setup, Models & Constraints, and Alembic Migrations."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import Engine, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import BACKEND_DIR, Settings, get_settings
from app.database import build_engine
from app.models import (
    Agent,
    ApprovalRequest,
    AuditLog,
    DatabaseConnection,
    Policy,
    QueryRequest,
    SandboxSession,
    User,
)

EXPECTED_TABLES = {
    "users",
    "revoked_tokens",
    "passkey_credentials",
    "passkey_enrollment_codes",
    "webauthn_challenges",
    "agents",
    "database_connections",
    "policies",
    "query_requests",
    "audit_logs",
    "approval_requests",
    "sandbox_sessions",
}


# ---------------------------------------------------------------------------
# 1. App and config
# ---------------------------------------------------------------------------


def test_health_endpoint(client: TestClient) -> None:
    """GET /health and GET /api/health return 200 and a status field."""
    for path in ("/health", "/api/health"):
        response = client.get(path)
        assert response.status_code == 200
        payload = response.json()
        assert payload["status"] == "healthy"
        assert payload["service"] == "AgentVaultX"
        assert payload["database"] == "connected"
        assert "timestamp" in payload


def test_settings_load_from_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    """Settings load strictly from environment variables."""
    monkeypatch.setenv("APP_NAME", "AgentVaultX-Test")
    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("DEV_AUTO_LOGIN", "false")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./tmp_test_meta.db")
    monkeypatch.setenv("DEMO_DATABASE_URL", "sqlite:///./tmp_test_demo.db")
    monkeypatch.setenv("SECRET_KEY", "env_loaded_jwt_secret_key_for_unit_test_0123456789")
    monkeypatch.setenv("JWT_ALGORITHM", "HS256")
    monkeypatch.setenv("ACCESS_TOKEN_EXPIRE_MINUTES", "45")
    monkeypatch.setenv("ENCRYPTION_KEY", "ZW52X2xvYWRlZF9mZXJuZXRfa2V5X2Zvcl91bml0X3Rlc3Q=")

    get_settings.cache_clear()
    loaded = Settings()
    assert loaded.APP_NAME == "AgentVaultX-Test"
    assert loaded.APP_ENV == "testing"
    assert loaded.DATABASE_URL == "sqlite:///./tmp_test_meta.db"
    assert loaded.DEMO_DATABASE_URL == "sqlite:///./tmp_test_demo.db"
    assert loaded.SECRET_KEY == "env_loaded_jwt_secret_key_for_unit_test_0123456789"
    assert loaded.JWT_ALGORITHM == "HS256"
    assert loaded.ACCESS_TOKEN_EXPIRE_MINUTES == 45


def test_env_example_exists_and_contains_only_placeholders() -> None:
    """.env.example exists and contains placeholder values only (no real secrets)."""
    env_example_path = BACKEND_DIR / ".env.example"
    assert env_example_path.is_file(), "backend/.env.example must exist"

    raw_text = env_example_path.read_text(encoding="utf-8")
    kv_pairs = {}
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        kv_pairs[key.strip()] = val.strip()

    assert "DATABASE_URL" in kv_pairs
    assert "DEMO_DATABASE_URL" in kv_pairs
    assert "SECRET_KEY" in kv_pairs
    assert "JWT_ALGORITHM" in kv_pairs
    assert "ACCESS_TOKEN_EXPIRE_MINUTES" in kv_pairs
    assert kv_pairs.get("DEV_AUTO_LOGIN") == "false"
    assert "ENCRYPTION_KEY" in kv_pairs
    assert "PLACEHOLDER" in kv_pairs["SECRET_KEY"].upper()
    assert "PLACEHOLDER" in kv_pairs["ENCRYPTION_KEY"].upper()


# ---------------------------------------------------------------------------
# 2. Database setup
# ---------------------------------------------------------------------------


def test_create_all_creates_exact_eight_tables(temp_db_engine: Engine) -> None:
    """Base.metadata.create_all creates the exact 8 required tables."""
    inspector = inspect(temp_db_engine)
    existing_tables = set(inspector.get_table_names())
    assert existing_tables == EXPECTED_TABLES


def test_pragma_foreign_keys_is_on_for_every_connection(temp_db_engine: Engine) -> None:
    """PRAGMA foreign_keys is ON (1) for every new connection opened from the engine."""
    with temp_db_engine.connect() as conn1:
        assert conn1.execute(text("PRAGMA foreign_keys")).scalar() == 1
    with temp_db_engine.connect() as conn2:
        assert conn2.execute(text("PRAGMA foreign_keys")).scalar() == 1


# ---------------------------------------------------------------------------
# 3. Models and constraints
# ---------------------------------------------------------------------------


def test_no_plaintext_password_or_api_key_columns(temp_db_engine: Engine) -> None:
    """No plaintext password or api_key columns exist (only password_hash and api_key_hash)."""
    inspector = inspect(temp_db_engine)

    user_cols = {col["name"] for col in inspector.get_columns("users")}
    assert "password_hash" in user_cols
    assert "password" not in user_cols
    assert "raw_password" not in user_cols

    agent_cols = {col["name"] for col in inspector.get_columns("agents")}
    assert "api_key_hash" in agent_cols
    assert "api_key_prefix" in agent_cols
    assert "api_key" not in agent_cols
    assert "raw_api_key" not in agent_cols

    db_conn_cols = {col["name"] for col in inspector.get_columns("database_connections")}
    assert "encrypted_connection_url" in db_conn_cols
    assert "connection_url" not in db_conn_cols
    assert "password" not in db_conn_cols


def test_expected_indexes_exist(temp_db_engine: Engine) -> None:
    """Expected indexes exist across all 8 tables."""
    inspector = inspect(temp_db_engine)

    user_indexes = {idx["name"] for idx in inspector.get_indexes("users")}
    assert {"ix_users_username", "ix_users_email"}.issubset(user_indexes)

    agent_indexes = {idx["name"] for idx in inspector.get_indexes("agents")}
    assert {
        "ix_agents_name",
        "ix_agents_api_key_prefix",
        "ix_agents_api_key_hash",
        "ix_agents_database_connection_id",
    }.issubset(agent_indexes)

    policy_indexes = {idx["name"] for idx in inspector.get_indexes("policies")}
    assert {
        "ix_policies_name",
        "ix_policies_agent_id",
        "ix_policies_priority",
        "ix_policies_is_active",
    }.issubset(policy_indexes)

    query_indexes = {idx["name"] for idx in inspector.get_indexes("query_requests")}
    assert {
        "ix_query_requests_agent_id",
        "ix_query_requests_decision",
        "ix_query_requests_risk_category",
        "ix_query_requests_execution_status",
    }.issubset(query_indexes)

    audit_indexes = {idx["name"] for idx in inspector.get_indexes("audit_logs")}
    assert {
        "ix_audit_logs_event_type",
        "ix_audit_logs_decision",
        "ix_audit_logs_created_at",
    }.issubset(audit_indexes)


def test_unique_constraints_enforced(db_session: Session) -> None:
    """Unique constraints work for username, agent name, and api_key_hash."""
    u1 = User(
        username="operator_one",
        email="operator1@example.test",
        password_hash="argon2id$hash1",
        role="admin",
    )
    db_session.add(u1)
    db_session.commit()

    # Duplicate username must fail
    u2 = User(
        username="operator_one",
        email="operator2@example.test",
        password_hash="argon2id$hash2",
        role="admin",
    )
    db_session.add(u2)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    a1 = Agent(
        name="support-agent",
        api_key_prefix="avx_supp",
        api_key_hash="unique_hash_1",
        access_mode="read_only",
    )
    db_session.add(a1)
    db_session.commit()

    # Duplicate agent name must fail
    a_dup_name = Agent(
        name="support-agent",
        api_key_prefix="avx_sup2",
        api_key_hash="unique_hash_2",
        access_mode="read_only",
    )
    db_session.add(a_dup_name)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Duplicate api_key_hash must fail
    a_dup_hash = Agent(
        name="refund-agent",
        api_key_prefix="avx_ref1",
        api_key_hash="unique_hash_1",
        access_mode="read_write",
    )
    db_session.add(a_dup_hash)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_foreign_key_constraints_enforced(db_session: Session) -> None:
    """Inserting a query_request with a missing agent_id fails due to foreign key enforcement."""
    db_conn = DatabaseConnection(
        name="delivery-demo",
        database_type="sqlite",
        encrypted_connection_url="gAAAAAB_encrypted",
    )
    db_session.add(db_conn)
    db_session.commit()

    orphan_query = QueryRequest(
        agent_id=99999,  # Non-existent agent_id
        database_connection_id=db_conn.id,
        raw_sql="SELECT * FROM orders",
        operation_type="SELECT",
        tables_accessed=["orders"],
        decision="ALLOW",
        decision_reason="Test missing FK",
        risk_score=10,
        risk_category="LOW",
        execution_status="NOT_EXECUTED",
    )
    db_session.add(orphan_query)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_not_null_and_check_constraints_enforced(db_session: Session) -> None:
    """NOT NULL and CHECK constraints reject invalid role, decision, and status values."""
    # Invalid user role must fail CHECK constraint
    bad_user = User(
        username="badrole",
        email="badrole@example.test",
        password_hash="argon2id$hash",
        role="super_hacker",
    )
    db_session.add(bad_user)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # NOT NULL violation on username
    null_user = User(
        username=None,  # type: ignore[arg-type]
        email="null@example.test",
        password_hash="argon2id$hash",
        role="admin",
    )
    db_session.add(null_user)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Valid base entities to test query_requests and approval_requests CHECK constraints
    db_conn = DatabaseConnection(
        name="delivery-demo-check",
        database_type="sqlite",
        encrypted_connection_url="gAAAAAB_encrypted",
    )
    agent = Agent(
        name="inventory-agent",
        api_key_prefix="avx_inv1",
        api_key_hash="hash_inv_1",
        access_mode="read_write",
    )
    db_session.add_all([db_conn, agent])
    db_session.commit()

    # Invalid decision on QueryRequest must fail CHECK constraint
    bad_decision_query = QueryRequest(
        agent_id=agent.id,
        database_connection_id=db_conn.id,
        raw_sql="SELECT 1",
        operation_type="SELECT",
        tables_accessed=[],
        decision="MAYBE_ALLOW",
        decision_reason="Invalid decision",
        risk_score=10,
        risk_category="LOW",
        execution_status="NOT_EXECUTED",
    )
    db_session.add(bad_decision_query)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Valid QueryRequest so we can test invalid ApprovalRequest status
    valid_query = QueryRequest(
        agent_id=agent.id,
        database_connection_id=db_conn.id,
        raw_sql="UPDATE refunds SET amount = 500 WHERE id = 1",
        operation_type="UPDATE",
        tables_accessed=["refunds"],
        decision="REQUIRE_APPROVAL",
        decision_reason="High refund amount",
        risk_score=75,
        risk_category="HIGH",
        execution_status="PENDING_APPROVAL",
    )
    db_session.add(valid_query)
    db_session.commit()

    bad_status_approval = ApprovalRequest(
        query_request_id=valid_query.id,
        agent_id=agent.id,
        database_connection_id=db_conn.id,
        status="INVALID_STATE",
        risk_score=75,
        risk_category="HIGH",
        reason="Should fail status check constraint",
    )
    db_session.add(bad_status_approval)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


# ---------------------------------------------------------------------------
# 4. Migrations
# ---------------------------------------------------------------------------


def test_alembic_upgrade_head_and_downgrade_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """alembic upgrade head on a fresh temporary SQLite file creates the 8 tables; downgrade base removes them."""
    migration_db = tmp_path / "alembic_fresh_meta.db"
    migration_url = f"sqlite:///{migration_db}"
    monkeypatch.setenv("DATABASE_URL", migration_url)
    get_settings.cache_clear()

    alembic_cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", migration_url)

    command.upgrade(alembic_cfg, "head")

    engine = build_engine(migration_url)
    try:
        inspector = inspect(engine)
        migrated_tables = set(inspector.get_table_names()) - {"alembic_version"}
        assert migrated_tables == EXPECTED_TABLES
    finally:
        engine.dispose()

    command.downgrade(alembic_cfg, "base")

    engine = build_engine(migration_url)
    try:
        inspector = inspect(engine)
        remaining_tables = set(inspector.get_table_names()) - {"alembic_version"}
        assert remaining_tables == set()
    finally:
        engine.dispose()
