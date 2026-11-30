"""Phase 8 test suite: Isolated SQLite backup sandbox (/api/sandbox) & real database aggregates (/api/dashboard)."""

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import secrets
import sys
from typing import Dict, Tuple

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.config import Settings, get_settings  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    ApprovalRequest,
    AuditLog,
    DatabaseConnection,
    QueryRequest,
    SandboxSession,
    User,
)
from app.models.demo_models import DEMO_SENSITIVE_TABLES  # noqa: E402
from app.schemas.sandbox import SandboxSimulateRequest  # noqa: E402
from app.security.encryption import encrypt_connection_url  # noqa: E402
from app.security.jwt import create_access_token  # noqa: E402
from app.security.passwords import hash_password  # noqa: E402
from app.seed_agents import seed_example_agents  # noqa: E402
from app.services.sandbox_service import (  # noqa: E402
    SandboxConfigurationError,
    resolve_and_validate_sandbox_dir,
    simulate_query_in_sandbox,
)
from demo.seed_delivery_db import seed_demo_database  # noqa: E402


def _setup_phase8_environment(
    db_session: Session,
    tmp_path: Path,
) -> Tuple[User, str, DatabaseConnection, Path, Dict[str, str]]:
    """Seed admin, isolated demo delivery DB, encrypted DB connection, and the 3 example agents."""
    admin = User(
        username=f"phase8_admin_{secrets.token_hex(3)}",
        email="phase8_admin@example.test",
        password_hash=hash_password(secrets.token_urlsafe(18)),
        role="admin",
        is_active=True,
    )
    db_session.add(admin)
    db_session.flush()

    demo_db_path = tmp_path / "phase8_protected_delivery_demo.db"
    demo_url = f"sqlite:///{demo_db_path}"
    seed_demo_database(demo_url)

    db_conn = DatabaseConnection(
        name="delivery-demo",
        description="Protected delivery SQLite database",
        database_type="sqlite",
        encrypted_connection_url=encrypt_connection_url(demo_url),
        sensitive_tables=list(DEMO_SENSITIVE_TABLES),
        is_active=True,
        created_by_user_id=admin.id,
    )
    db_session.add(db_conn)
    db_session.commit()
    db_session.refresh(admin)
    db_session.refresh(db_conn)

    seed_summary = seed_example_agents(
        db_session,
        database_connection=db_conn,
        rotate_existing_keys=True,
    )
    agent_keys = dict(seed_summary.newly_issued_api_keys)
    admin_token, _, _ = create_access_token(user_id=admin.id, role="admin")
    return admin, admin_token, db_conn, demo_db_path, agent_keys


# ---------------------------------------------------------------------------
# 1. Auth Guard (401 without admin JWT) & SANDBOX_TEMP_DIR Path Traversal Validation
# ---------------------------------------------------------------------------


def test_sandbox_and_dashboard_routes_require_admin_jwt_and_reject_path_traversal(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """All /api/sandbox and /api/dashboard routes return 401 without admin JWT, and SANDBOX_TEMP_DIR blocks traversal."""
    _admin, _admin_token, _db_conn, _demo_path, agent_keys = _setup_phase8_environment(
        db_session, tmp_path
    )

    protected_calls = [
        ("POST", "/api/sandbox/simulate", {"sql": "SELECT id FROM orders WHERE id = ?", "params": [1]}),
        ("GET", "/api/sandbox/sessions", None),
        ("GET", "/api/sandbox/1", None),
        ("GET", "/api/dashboard/stats", None),
        ("GET", "/api/dashboard/activity", None),
        ("GET", "/api/dashboard/security-events", None),
    ]

    # 1. Unauthenticated requests -> 401
    for method, path, body in protected_calls:
        resp = client.request(method, path, json=body) if body else client.request(method, path)
        assert resp.status_code == 401, f"Expected 401 on {method} {path}, got {resp.status_code}"

    # 2. Agent API key cannot access admin sandbox or dashboard routes -> 401
    agent_headers = {"X-API-Key": agent_keys["support-agent"]}
    for method, path, body in protected_calls:
        resp = (
            client.request(method, path, headers=agent_headers, json=body)
            if body
            else client.request(method, path, headers=agent_headers)
        )
        assert resp.status_code == 401, f"Expected 401 for agent key on {method} {path}"

    # 3. Path traversal validation in Settings and resolve_and_validate_sandbox_dir
    for unsafe_dir in (
        "../outside_sandbox",
        "data/../../etc/passwd",
        "..\\windows_escape",
        "\\\\remote-host\\share\\sandbox",
        "",
    ):
        with pytest.raises(SandboxConfigurationError):
            resolve_and_validate_sandbox_dir(unsafe_dir)

        monkeypatch.setenv("SANDBOX_TEMP_DIR", unsafe_dir)
        get_settings.cache_clear()
        with pytest.raises(ValidationError):
            Settings()

    # Null-byte path rejected by both resolve_and_validate_sandbox_dir and Settings keyword init
    with pytest.raises(SandboxConfigurationError):
        resolve_and_validate_sandbox_dir("data/sandbox\x00evil")
    with pytest.raises(ValidationError):
        Settings(SANDBOX_TEMP_DIR="data/sandbox\x00evil")

    # Restore valid isolated sandbox directory inside tmp_path
    valid_sandbox_dir = tmp_path / "sandbox_tmp"
    monkeypatch.setenv("SANDBOX_TEMP_DIR", str(valid_sandbox_dir))
    get_settings.cache_clear()
    resolved = resolve_and_validate_sandbox_dir()
    assert resolved == valid_sandbox_dir.resolve()


# ---------------------------------------------------------------------------
# 2. Byte-Identical Demo DB, Destructive SQL Only Affects Copy, Row Limit & SIMULATED Label
# ---------------------------------------------------------------------------


def test_sandbox_destructive_sql_only_affects_copy_and_real_demo_db_remains_byte_identical(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    """Destructive DELETE/UPDATE in sandbox captures before/after state on backup copy, rolls back, deletes temp file, labels SIMULATED, and leaves real demo DB byte-identical."""
    _admin, admin_token, db_conn, demo_db_path, _keys = _setup_phase8_environment(
        db_session, tmp_path
    )
    headers = {"Authorization": f"Bearer {admin_token}"}
    sandbox_dir = Path(get_settings().SANDBOX_TEMP_DIR)

    bytes_before = demo_db_path.read_bytes()
    sha256_before = hashlib.sha256(bytes_before).hexdigest()

    refund_agent = db_session.execute(
        select(Agent).where(Agent.name == "refund-agent")
    ).scalar_one()

    # A. Destructive unbounded DELETE FROM refunds (blocked by policy for live agents, simulated on backup copy)
    del_resp = client.post(
        "/api/sandbox/simulate",
        headers=headers,
        json={
            "sql": "DELETE FROM refunds",
            "agent_id": refund_agent.id,
            "database_connection_id": db_conn.id,
        },
    )
    assert del_resp.status_code == 200
    del_body = del_resp.json()

    assert del_body["execution_mode_label"] == "SIMULATED"
    assert del_body["execution_status"] == "SIMULATED"
    assert del_body["executed"] is False
    assert "EXECUTED" not in (del_body["execution_mode_label"], del_body["execution_status"])
    assert del_body["status"] == "COMPLETED"
    assert del_body["rolled_back"] is True
    assert del_body["policy_decision"] == "BLOCK"
    assert del_body["risk_category"] == "CRITICAL"

    initial_refund_count = del_body["before_state"]["refunds"]["row_count"]
    assert initial_refund_count >= 20
    assert del_body["rows_affected"] == initial_refund_count
    assert del_body["after_state"]["refunds"]["row_count"] == 0
    assert del_body["after_state"]["refunds"]["sample_rows"] == []

    # Temp file was cleaned up immediately
    assert list(sandbox_dir.glob("*")) == []

    # B. Parameterized UPDATE on orders (`REQUIRE_APPROVAL` / `BLOCK` depending on agent)
    upd_resp = client.post(
        "/api/sandbox/simulate",
        headers=headers,
        json={
            "sql": "UPDATE orders SET order_status = ? WHERE id = ?",
            "params": ["cancelled", 1],
            "database_connection_id": db_conn.id,
        },
    )
    assert upd_resp.status_code == 200
    upd_body = upd_resp.json()
    assert upd_body["execution_mode_label"] == "SIMULATED"
    assert upd_body["executed"] is False
    assert upd_body["rolled_back"] is True
    assert upd_body["rows_affected"] == 1
    assert upd_body["after_state"]["orders"]["sample_rows"][0]["order_status"] == "cancelled"
    assert list(sandbox_dir.glob("*")) == []

    # C. Row limit enforcement on SELECT (`max_rows=5` on 200 orders)
    sel_resp = client.post(
        "/api/sandbox/simulate",
        headers=headers,
        json={
            "sql": "SELECT id, order_status, total_amount FROM orders WHERE total_amount >= ?",
            "params": [0.0],
            "database_connection_id": db_conn.id,
            "max_rows": 5,
        },
    )
    assert sel_resp.status_code == 200
    sel_body = sel_resp.json()
    assert sel_body["execution_mode_label"] == "SIMULATED"
    assert sel_body["executed"] is False
    assert len(sel_body["query_output"]) == 5
    assert sel_body["truncated"] is True
    # Confirm Order #1 in real demo DB was NOT mutated to 'cancelled' by the prior UPDATE simulation
    order_1_rows = [r for r in sel_body["query_output"] if r["id"] == 1]
    if order_1_rows:
        assert order_1_rows[0]["order_status"] == upd_body["before_state"]["orders"]["sample_rows"][0]["order_status"]

    # D. Real demo DB file is 100% byte-for-byte identical before and after all simulations!
    bytes_after = demo_db_path.read_bytes()
    sha256_after = hashlib.sha256(bytes_after).hexdigest()
    assert sha256_after == sha256_before
    assert bytes_after == bytes_before

    # E. Verify persisted sandbox_sessions via GET /api/sandbox/sessions and GET /api/sandbox/{id}
    list_resp = client.get("/api/sandbox/sessions", headers=headers)
    assert list_resp.status_code == 200
    list_body = list_resp.json()
    assert list_body["total"] == 3
    for item in list_body["items"]:
        assert item["execution_mode_label"] == "SIMULATED"
        assert item["execution_status"] == "SIMULATED"
        assert item["executed"] is False
        assert str(demo_db_path) not in str(item)

    detail_resp = client.get(f"/api/sandbox/{del_body['id']}", headers=headers)
    assert detail_resp.status_code == 200
    assert detail_resp.json()["rows_affected"] == initial_refund_count
    assert detail_resp.json()["execution_mode_label"] == "SIMULATED"


# ---------------------------------------------------------------------------
# 3. Timeout, Authorizer Enforcement, and Guaranteed Temp File Cleanup on Error
# ---------------------------------------------------------------------------


def test_sandbox_timeout_authorizer_and_temp_file_cleanup_on_errors(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    """Timeout, FK integrity failure, authorizer block, and mid-run exceptions all roll back and delete the temp file without leaking secrets or SQL."""
    admin, admin_token, db_conn, demo_db_path, _keys = _setup_phase8_environment(
        db_session, tmp_path
    )
    headers = {"Authorization": f"Bearer {admin_token}"}
    sandbox_dir = Path(get_settings().SANDBOX_TEMP_DIR)
    bytes_before = demo_db_path.read_bytes()

    support_agent = db_session.execute(
        select(Agent).where(Agent.name == "support-agent")
    ).scalar_one()

    # 1. Timeout enforcement via progress handler on CPU-bound recursive CTE
    heavy_sql = (
        "WITH RECURSIVE spin(n) AS ("
        "SELECT ? UNION ALL SELECT n + 1 FROM spin WHERE n < ?"
        ") SELECT COUNT(*) FROM spin, orders"
    )
    timeout_resp = client.post(
        "/api/sandbox/simulate",
        headers=headers,
        json={
            "sql": heavy_sql,
            "params": [1, 50_000_000],
            "database_connection_id": db_conn.id,
            "timeout_seconds": 0.05,
        },
    )
    assert timeout_resp.status_code == 200
    timeout_body = timeout_resp.json()
    assert timeout_body["status"] == "TIMEOUT"
    assert timeout_body["execution_mode_label"] == "SIMULATED"
    assert timeout_body["rolled_back"] is True
    assert "spin" not in (timeout_body["error_message"] or "")
    assert "Traceback" not in timeout_resp.text
    assert list(sandbox_dir.glob("*")) == []

    # 2. Authorizer / query_only enforcement when enforce_agent_scope=True for read-only support-agent
    authz_resp = client.post(
        "/api/sandbox/simulate",
        headers=headers,
        json={
            "sql": "SELECT id, email FROM customers WHERE id = ?",
            "params": [1],
            "agent_id": support_agent.id,
            "database_connection_id": db_conn.id,
            "enforce_agent_scope": True,
        },
    )
    assert authz_resp.status_code == 200
    authz_body = authz_resp.json()
    assert authz_body["status"] == "BLOCKED"
    assert authz_body["execution_mode_label"] == "SIMULATED"
    assert authz_body["query_output"] == []
    assert list(sandbox_dir.glob("*")) == []

    # 3. Foreign-key IntegrityError inside transaction -> status ERROR + temp file deleted
    fk_resp = client.post(
        "/api/sandbox/simulate",
        headers=headers,
        json={
            "sql": "DELETE FROM customers WHERE id = ?",
            "params": [1],
            "database_connection_id": db_conn.id,
        },
    )
    assert fk_resp.status_code == 200
    fk_body = fk_resp.json()
    assert fk_body["status"] == "ERROR"
    assert fk_body["execution_mode_label"] == "SIMULATED"
    assert fk_body["rolled_back"] is True
    assert "customers" not in (fk_body["error_message"] or "")
    assert list(sandbox_dir.glob("*")) == []

    # 4. Unexpected mid-transaction Python exception after temp backup exists -> temp file STILL deleted!
    observed_temp_paths = []

    def _boom_after_backup(temp_file: Path) -> None:
        observed_temp_paths.append(temp_file)
        assert temp_file.is_file()
        raise RuntimeError("Simulated unexpected crash mid-transaction")

    crash_result = simulate_query_in_sandbox(
        db_session,
        admin=admin,
        payload=SandboxSimulateRequest(
            sql="SELECT id FROM orders WHERE id = ?",
            params=[1],
            database_connection_id=db_conn.id,
        ),
        execution_hook=_boom_after_backup,
    )
    assert len(observed_temp_paths) == 1
    assert not observed_temp_paths[0].exists()
    assert list(sandbox_dir.glob("*")) == []
    assert crash_result.status == "ERROR"
    assert crash_result.execution_mode_label == "SIMULATED"
    assert "Simulated unexpected crash" not in (crash_result.error_message or "")

    # Real demo DB remains byte-identical after all error scenarios
    assert demo_db_path.read_bytes() == bytes_before


# ---------------------------------------------------------------------------
# 4. Dashboard Real Database Aggregates (/stats, /activity, /security-events) Across 24h / 7d / 30d
# ---------------------------------------------------------------------------


def test_dashboard_stats_activity_and_security_events_match_seeded_database_records(
    client: TestClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    """Verify /api/dashboard/stats, /activity, and /security-events return exact database aggregates across 24h, 7d, and 30d."""
    _admin, admin_token, db_conn, _demo_path, agent_keys = _setup_phase8_environment(
        db_session, tmp_path
    )
    headers = {"Authorization": f"Bearer {admin_token}"}

    # Execute 3 live agent queries through POST /api/queries/evaluate:
    # 1) support-agent ALLOW (LOW risk)
    r_allow = client.post(
        "/api/queries/evaluate",
        headers={"X-API-Key": agent_keys["support-agent"]},
        json={"sql": "SELECT id, order_status FROM orders WHERE id = ?", "params": [1]},
    )
    assert r_allow.status_code == 200

    # 2) support-agent BLOCK reading sensitive customers table (MEDIUM/HIGH risk)
    r_block = client.post(
        "/api/queries/evaluate",
        headers={"X-API-Key": agent_keys["support-agent"]},
        json={"sql": "SELECT id, email FROM customers WHERE id = ?", "params": [1]},
    )
    assert r_block.status_code == 403

    # 3) refund-agent REQUIRE_APPROVAL updating refund > 100 (creates 1 PENDING approval)
    r_approval = client.post(
        "/api/queries/evaluate",
        headers={"X-API-Key": agent_keys["refund-agent"]},
        json={"sql": "UPDATE refunds SET amount = ? WHERE id = ?", "params": [250.0, 1]},
    )
    assert r_approval.status_code == 202

    # 4) Seed one historical CRITICAL blocked query + audit row 12 days ago (outside 24h & 7d, inside 30d)
    inv_agent = db_session.execute(
        select(Agent).where(Agent.name == "inventory-agent")
    ).scalar_one()
    twelve_days_ago = datetime.now(timezone.utc) - timedelta(days=12)

    historical_qr = QueryRequest(
        agent_id=inv_agent.id,
        database_connection_id=db_conn.id,
        raw_sql="DELETE FROM inventory",
        normalized_sql="DELETE FROM inventory",
        operation_type="DELETE",
        tables_accessed=["inventory"],
        touches_sensitive_table=False,
        parameters={},
        decision="BLOCK",
        triggered_policy_id=None,
        decision_reason="Access denied: DELETE without a WHERE clause is always blocked.",
        risk_score=95,
        risk_category="CRITICAL",
        risk_rules_triggered=["DELETE_WITHOUT_WHERE"],
        risk_explanation="Unbounded DELETE.",
        execution_status="NOT_EXECUTED",
        created_at=twelve_days_ago,
    )
    db_session.add(historical_qr)
    db_session.flush()

    db_session.add(
        AuditLog(
            event_type="QUERY_BLOCKED",
            actor_type="agent",
            agent_id=inv_agent.id,
            database_connection_id=db_conn.id,
            query_request_id=historical_qr.id,
            decision="BLOCK",
            risk_score=95,
            risk_category="CRITICAL",
            reason="Historical unbounded DELETE blocked.",
            details={},
            ip_address="127.0.0.1",
            created_at=twelve_days_ago,
        )
    )
    db_session.commit()

    # 5) Run 1 sandbox simulation so sandbox_simulations == 1
    sim_resp = client.post(
        "/api/sandbox/simulate",
        headers=headers,
        json={
            "sql": "SELECT id, sku FROM products WHERE id = ?",
            "params": [1],
            "database_connection_id": db_conn.id,
        },
    )
    assert sim_resp.status_code == 200
    assert db_session.execute(select(SandboxSession)).scalars().all()

    # --- Verify 24h stats ---
    stats_24h = client.get("/api/dashboard/stats?time_range=24h", headers=headers)
    assert stats_24h.status_code == 200
    s24 = stats_24h.json()
    assert s24["time_range"] == "24h"
    assert s24["total_queries"] == 3
    assert s24["allowed_queries"] == 1
    assert s24["blocked_queries"] == 1
    assert s24["approval_required_queries"] == 1
    assert s24["executed_queries"] == 1
    assert s24["pending_approvals"] == 1
    assert s24["total_agents"] == 3
    assert s24["active_agents"] == 3
    assert s24["total_databases"] == 1
    assert s24["sandbox_simulations"] == 1
    assert s24["decisions"] == {"ALLOW": 1, "BLOCK": 1, "REQUIRE_APPROVAL": 1}

    # Top agent in 24h is support-agent (2 queries: 1 ALLOW, 1 BLOCK), followed by refund-agent (1 query)
    assert len(s24["top_agents"]) == 2
    assert s24["top_agents"][0]["agent_name"] == "support-agent"
    assert s24["top_agents"][0]["total_queries"] == 2
    assert s24["top_agents"][0]["allowed_count"] == 1
    assert s24["top_agents"][0]["blocked_count"] == 1
    assert s24["top_agents"][1]["agent_name"] == "refund-agent"
    assert s24["top_agents"][1]["approval_required_count"] == 1

    # --- Verify 7d stats (still excludes 12-day-old historical query) ---
    stats_7d = client.get("/api/dashboard/stats?range=7d", headers=headers)
    assert stats_7d.status_code == 200
    assert stats_7d.json()["total_queries"] == 3

    # --- Verify 30d stats (includes the 12-day-old CRITICAL blocked query!) ---
    stats_30d = client.get("/api/dashboard/stats?time_range=30d", headers=headers)
    assert stats_30d.status_code == 200
    s30 = stats_30d.json()
    assert s30["total_queries"] == 4
    assert s30["blocked_queries"] == 2
    assert s30["critical_risk_queries"] >= 1
    assert s30["high_or_critical_risk_queries"] >= 1
    assert len(s30["top_agents"]) == 3

    # Invalid time_range returns 400
    bad_range = client.get("/api/dashboard/stats?time_range=999d", headers=headers)
    assert bad_range.status_code == 400

    # --- Verify /api/dashboard/activity ---
    act_24h = client.get("/api/dashboard/activity?time_range=24h", headers=headers)
    assert act_24h.status_code == 200
    act_body = act_24h.json()
    assert len(act_body["buckets"]) == 24
    assert sum(b["total"] for b in act_body["buckets"]) == 3
    assert len(act_body["recent_queries"]) == 3

    act_30d = client.get("/api/dashboard/activity?time_range=30d", headers=headers)
    assert act_30d.status_code == 200
    assert len(act_30d.json()["buckets"]) == 30
    assert sum(b["total"] for b in act_30d.json()["buckets"]) == 4

    # --- Verify /api/dashboard/security-events ---
    sec_24h = client.get("/api/dashboard/security-events?time_range=24h", headers=headers)
    assert sec_24h.status_code == 200
    sec24_body = sec_24h.json()
    assert sec24_body["total"] >= 2
    assert sec24_body["blocked_count"] >= 1
    event_types_24h = {item["event_type"] for item in sec24_body["items"]}
    assert "QUERY_BLOCKED" in event_types_24h
    assert "QUERY_APPROVAL_REQUIRED" in event_types_24h

    sec_30d = client.get("/api/dashboard/security-events?time_range=30d", headers=headers)
    assert sec_30d.status_code == 200
    assert sec_30d.json()["total"] == sec24_body["total"] + 1
    assert sec_30d.json()["blocked_count"] == sec24_body["blocked_count"] + 1

    # Ensure zero API keys or DB paths leaked in any dashboard payload
    combined_text = stats_30d.text + act_30d.text + sec_30d.text
    for raw_key in agent_keys.values():
        assert raw_key not in combined_text
    assert "phase8_protected_delivery_demo.db" not in combined_text
    assert db_session.execute(select(ApprovalRequest)).scalars().one().status == "PENDING"
