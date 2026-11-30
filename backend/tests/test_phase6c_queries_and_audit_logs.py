"""Phase 6C end-to-end test suite: POST /api/queries/evaluate, GET /api/queries, and GET /api/audit-logs."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets
import sys
from typing import Dict

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.config import get_settings  # noqa: E402
from app.models import (  # noqa: E402
    ApprovalRequest,
    AuditLog,
    DatabaseConnection,
    Policy,
    QueryRequest,
    User,
)
from app.security.jwt import create_access_token  # noqa: E402
from app.security.passwords import hash_password  # noqa: E402
from app.security.rate_limit import reset_rate_limit_and_lockout_state  # noqa: E402
from app.seed_agents import seed_example_agents  # noqa: E402
from app.seed_policies import ensure_demo_database_connection  # noqa: E402
from app.services.db_adapter import execute_parameterized_query  # noqa: E402
from demo.seed_delivery_db import seed_demo_database  # noqa: E402


def _seed_user_token(db_session: Session, *, role: str = "admin") -> tuple[User, str]:
    username = f"p6c_{role}_{secrets.token_hex(4)}"
    user = User(
        username=username,
        email=f"{username}@local.invalid",
        password_hash=hash_password(secrets.token_urlsafe(18)),
        role=role,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    token, _jti, _exp = create_access_token(user_id=user.id, role=user.role)
    return user, token


@pytest.fixture()
def seeded_demo_env(
    tmp_path: Path,
    db_session: Session,
) -> tuple[str, DatabaseConnection, Dict[str, str]]:
    """Seed an isolated temporary demo delivery DB + the 3 reference agents and policies."""
    demo_db_file = tmp_path / "phase6c_delivery_demo.db"
    demo_url = f"sqlite:///{demo_db_file}"
    seed_demo_database(demo_url)

    db_conn = ensure_demo_database_connection(
        db_session,
        connection_name="delivery-demo",
        demo_database_url=demo_url,
    )
    summary = seed_example_agents(db_session, database_connection=db_conn)
    return demo_url, db_conn, summary.newly_issued_api_keys


# ---------------------------------------------------------------------------
# 1. End-to-End ALLOW, BLOCK & REQUIRE_APPROVAL Across the 3 Example Agents
# ---------------------------------------------------------------------------


def test_end_to_end_allow_block_and_require_approval_for_three_example_agents(
    client: TestClient,
    db_session: Session,
    seeded_demo_env: tuple[str, DatabaseConnection, Dict[str, str]],
) -> None:
    """Verify ALLOW, BLOCK, and REQUIRE_APPROVAL end-to-end across support-agent, refund-agent, and inventory-agent."""
    demo_url, db_conn, api_keys = seeded_demo_env
    _admin, admin_jwt = _seed_user_token(db_session, role="admin")
    admin_headers = {"Authorization": f"Bearer {admin_jwt}"}

    support_headers = {"X-API-Key": api_keys["support-agent"]}
    refund_headers = {"X-API-Key": api_keys["refund-agent"]}
    inventory_headers = {"X-API-Key": api_keys["inventory-agent"]}

    collected_response_blobs = []

    # --- A. support-agent ---
    # A1. ALLOW: read orders
    sup_allow = client.post(
        "/api/queries/evaluate",
        headers=support_headers,
        json={
            "sql": "SELECT id, order_status, total_amount FROM orders WHERE id = ?",
            "params": [1],
        },
    )
    assert sup_allow.status_code == 200, sup_allow.text
    sup_allow_body = sup_allow.json()
    collected_response_blobs.append(sup_allow.text)
    assert sup_allow_body["decision"] == "ALLOW"
    assert sup_allow_body["executed"] is True
    assert sup_allow_body["execution_status"] == "EXECUTED"
    assert len(sup_allow_body["rows"]) == 1
    assert sup_allow_body["rows"][0]["id"] == 1

    # A2. BLOCK: support-agent reading sensitive `customers` table
    sup_cust_block = client.post(
        "/api/queries/evaluate",
        headers=support_headers,
        json={
            "sql": "SELECT id, full_name, email FROM customers WHERE id = ?",
            "params": [1],
        },
    )
    assert sup_cust_block.status_code == 403
    sup_cust_body = sup_cust_block.json()
    collected_response_blobs.append(sup_cust_block.text)
    assert sup_cust_body["decision"] == "BLOCK"
    assert sup_cust_body["executed"] is False
    assert sup_cust_body["execution_status"] == "NOT_EXECUTED"
    assert sup_cust_body["touches_sensitive_table"] is True
    assert sup_cust_body["rows"] == []

    # A3. BLOCK: support-agent attempting UPDATE on orders (read-only agent)
    sup_write_block = client.post(
        "/api/queries/evaluate",
        headers=support_headers,
        json={
            "sql": "UPDATE orders SET order_status = ? WHERE id = ?",
            "params": ["cancelled", 1],
        },
    )
    assert sup_write_block.status_code == 403
    assert sup_write_block.json()["decision"] == "BLOCK"
    assert sup_write_block.json()["executed"] is False

    # --- B. refund-agent ---
    # B1. ALLOW: UPDATE refunds with amount <= threshold (100.0)
    ref_allow = client.post(
        "/api/queries/evaluate",
        headers=refund_headers,
        json={
            "sql": "UPDATE refunds SET amount = ? WHERE id = ?",
            "params": [45.0, 1],
        },
    )
    assert ref_allow.status_code == 200, ref_allow.text
    ref_allow_body = ref_allow.json()
    collected_response_blobs.append(ref_allow.text)
    assert ref_allow_body["decision"] == "ALLOW"
    assert ref_allow_body["executed"] is True
    assert ref_allow_body["execution_status"] == "EXECUTED"
    assert ref_allow_body["rows_affected"] == 1

    # B2. REQUIRE_APPROVAL: UPDATE refunds with amount > threshold (250.0 > 100.0) -> pending, NOT executed!
    ref_approval = client.post(
        "/api/queries/evaluate",
        headers=refund_headers,
        json={
            "sql": "UPDATE refunds SET amount = ? WHERE id = ?",
            "params": [250.0, 1],
        },
    )
    assert ref_approval.status_code == 202, ref_approval.text
    ref_approval_body = ref_approval.json()
    collected_response_blobs.append(ref_approval.text)
    assert ref_approval_body["decision"] == "REQUIRE_APPROVAL"
    assert ref_approval_body["executed"] is False
    assert ref_approval_body["execution_status"] == "PENDING_APPROVAL"
    assert ref_approval_body["approval_status"] == "PENDING"
    assert ref_approval_body["approval_request_id"] is not None

    # Verify DB was NOT modified by REQUIRE_APPROVAL (amount is still 45.0, NOT 250.0)
    verify_refund = execute_parameterized_query(
        demo_url,
        "SELECT id, amount FROM refunds WHERE id = ?",
        [1],
        allowed_operations={"SELECT"},
        allowed_tables={"refunds"},
        read_only=True,
    )
    assert verify_refund.rows[0]["amount"] == 45.0

    # Verify ApprovalRequest row exists in metadata DB with status="PENDING"
    approval_row = db_session.execute(
        select(ApprovalRequest).where(
            ApprovalRequest.id == ref_approval_body["approval_request_id"]
        )
    ).scalar_one()
    assert approval_row.status == "PENDING"
    assert approval_row.query_request_id == ref_approval_body["query_request_id"]

    # B3. BLOCK: DELETE without WHERE is ALWAYS blocked
    ref_del_no_where = client.post(
        "/api/queries/evaluate",
        headers=refund_headers,
        json={"sql": "DELETE FROM refunds"},
    )
    assert ref_del_no_where.status_code == 403
    assert ref_del_no_where.json()["decision"] == "BLOCK"
    assert ref_del_no_where.json()["executed"] is False
    collected_response_blobs.append(ref_del_no_where.text)

    # B4. BLOCK: DELETE even with WHERE is blocked for refund-agent
    ref_del_where = client.post(
        "/api/queries/evaluate",
        headers=refund_headers,
        json={"sql": "DELETE FROM refunds WHERE id = ?", "params": [1]},
    )
    assert ref_del_where.status_code == 403
    assert ref_del_where.json()["decision"] == "BLOCK"

    # --- C. inventory-agent ---
    # C1. ALLOW: SELECT inventory
    inv_read = client.post(
        "/api/queries/evaluate",
        headers=inventory_headers,
        json={
            "sql": "SELECT product_id, quantity_on_hand FROM inventory WHERE product_id = ?",
            "params": [1],
        },
    )
    assert inv_read.status_code == 200
    assert inv_read.json()["decision"] == "ALLOW"
    assert inv_read.json()["executed"] is True
    collected_response_blobs.append(inv_read.text)

    # C2. ALLOW: UPDATE inventory with WHERE
    inv_upd = client.post(
        "/api/queries/evaluate",
        headers=inventory_headers,
        json={
            "sql": "UPDATE inventory SET quantity_on_hand = ? WHERE product_id = ?",
            "params": [92, 1],
        },
    )
    assert inv_upd.status_code == 200
    assert inv_upd.json()["decision"] == "ALLOW"
    assert inv_upd.json()["rows_affected"] == 1
    collected_response_blobs.append(inv_upd.text)

    # C3. BLOCK: inventory-agent DELETE without WHERE & DELETE with WHERE
    inv_del_all = client.post(
        "/api/queries/evaluate",
        headers=inventory_headers,
        json={"sql": "DELETE FROM inventory"},
    )
    assert inv_del_all.status_code == 403
    assert inv_del_all.json()["decision"] == "BLOCK"

    # Verify audit rows exist for EVERY decision (including all blocked queries!)
    queries_list = client.get("/api/queries", headers=admin_headers)
    assert queries_list.status_code == 200
    collected_response_blobs.append(queries_list.text)
    assert queries_list.json()["total"] == 10

    audits_list = client.get("/api/audit-logs?actor_type=agent", headers=admin_headers)
    assert audits_list.status_code == 200
    collected_response_blobs.append(audits_list.text)
    assert audits_list.json()["total"] == 10

    blocked_audits = client.get(
        "/api/audit-logs?decision=BLOCK&actor_type=agent",
        headers=admin_headers,
    )
    assert blocked_audits.status_code == 200
    assert blocked_audits.json()["total"] == 5
    for item in blocked_audits.json()["items"]:
        assert item["event_type"] == "QUERY_BLOCKED"
        assert item["decision"] == "BLOCK"

    # Detail endpoints work and never expose keys or credentials
    first_qid = queries_list.json()["items"][0]["id"]
    q_detail = client.get(f"/api/queries/{first_qid}", headers=admin_headers)
    assert q_detail.status_code == 200
    collected_response_blobs.append(q_detail.text)

    first_aid = audits_list.json()["items"][0]["id"]
    a_detail = client.get(f"/api/audit-logs/{first_aid}", headers=admin_headers)
    assert a_detail.status_code == 200
    collected_response_blobs.append(a_detail.text)

    # Assert NO agent API key, Argon2 hash, encrypted URL, or plaintext DB URL appears in ANY response
    combined_text = "\n".join(collected_response_blobs)
    for raw_key in api_keys.values():
        assert raw_key not in combined_text
    assert db_conn.encrypted_connection_url not in combined_text
    assert demo_url not in combined_text
    assert "$argon2id$" not in combined_text


# ---------------------------------------------------------------------------
# 2. Failed Execution Audit Row, Invalid SQL Audit Row & Rate Limiting
# ---------------------------------------------------------------------------


def test_failed_execution_and_invalid_sql_write_audit_rows_and_route_is_rate_limited(
    client: TestClient,
    db_session: Session,
    seeded_demo_env: tuple[str, DatabaseConnection, Dict[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Runtime execution failure (FK error) and invalid/unparameterized SQL both write audit rows without secrets, and route enforces rate limits."""
    _demo_url, db_conn, api_keys = seeded_demo_env
    inventory_headers = {"X-API-Key": api_keys["inventory-agent"]}

    # Add an ALLOW INSERT policy on inventory so we can trigger a runtime FK constraint failure in db_adapter
    inv_agent_id = (
        db_session.execute(
            select(Policy.agent_id).where(
                Policy.name == "inventory-agent-allow-update-inventory"
            )
        )
        .scalars()
        .first()
    )
    db_session.add(
        Policy(
            name="inventory-agent-allow-insert-inventory",
            description="Allow INSERT on inventory for FK test",
            agent_id=inv_agent_id,
            database_connection_id=db_conn.id,
            effect="ALLOW",
            priority=100,
            allowed_operations=["INSERT"],
            target_tables=["inventory"],
            conditions={},
            is_active=True,
        )
    )
    db_session.commit()

    # 1. Runtime FK failure -> QueryRequest(FAILED) + AuditLog(QUERY_EXECUTION_FAILED)
    fk_fail = client.post(
        "/api/queries/evaluate",
        headers=inventory_headers,
        json={
            "sql": "INSERT INTO inventory (product_id, warehouse_code, quantity_on_hand, reorder_threshold, updated_at) VALUES (?, ?, ?, ?, ?)",
            "params": [999999, "WH-FAIL-1", 5, 2, "2026-11-30T00:00:00Z"],
        },
    )
    assert fk_fail.status_code == 400
    assert fk_fail.json()["decision"] == "ALLOW"
    assert fk_fail.json()["execution_status"] == "FAILED"
    assert fk_fail.json()["executed"] is False
    assert fk_fail.json()["error_code"] == "INTEGRITY_CONSTRAINT_VIOLATION"

    failed_audit = db_session.execute(
        select(AuditLog).where(AuditLog.event_type == "QUERY_EXECUTION_FAILED")
    ).scalar_one()
    assert failed_audit.query_request_id == fk_fail.json()["query_request_id"]
    assert "WH-FAIL-1" not in json.dumps(failed_audit.details)

    # 2. Invalid / unparameterized SQL with literal secret -> BLOCK + AuditLog with sql_statement=None
    unparam_resp = client.post(
        "/api/queries/evaluate",
        headers=inventory_headers,
        json={
            "sql": "SELECT * FROM products WHERE sku = 'INLINE_LITERAL_SECRET_5544'",
        },
    )
    assert unparam_resp.status_code == 403
    assert unparam_resp.json()["decision"] == "BLOCK"
    assert "INLINE_LITERAL_SECRET_5544" not in unparam_resp.text

    unparam_audit = db_session.execute(
        select(AuditLog).where(
            AuditLog.query_request_id == unparam_resp.json()["query_request_id"]
        )
    ).scalar_one()
    assert unparam_audit.event_type == "QUERY_BLOCKED"
    assert unparam_audit.sql_statement is None

    # 3. Rate limiting on POST /api/queries/evaluate
    monkeypatch.setenv("RATE_LIMIT_DEFAULT", "2/minute")
    get_settings.cache_clear()
    reset_rate_limit_and_lockout_state()

    for _ in range(2):
        ok_r = client.post(
            "/api/queries/evaluate",
            headers=inventory_headers,
            json={"sql": "SELECT id, name FROM products WHERE id = ?", "params": [1]},
        )
        assert ok_r.status_code == 200

    throttled = client.post(
        "/api/queries/evaluate",
        headers=inventory_headers,
        json={"sql": "SELECT id, name FROM products WHERE id = ?", "params": [1]},
    )
    assert throttled.status_code == 429


# ---------------------------------------------------------------------------
# 3. Admin Pagination, Filters (Agent, Decision, Risk, Date Range) & Auth Guards
# ---------------------------------------------------------------------------


def test_queries_and_audit_logs_admin_auth_pagination_and_filters(
    client: TestClient,
    db_session: Session,
    seeded_demo_env: tuple[str, DatabaseConnection, Dict[str, str]],
) -> None:
    """GET /api/queries and GET /api/audit-logs enforce admin JWT and support agent, decision, risk, date-range, and pagination."""
    _demo_url, _db_conn, api_keys = seeded_demo_env
    _admin, admin_jwt = _seed_user_token(db_session, role="admin")
    _auditor, auditor_jwt = _seed_user_token(db_session, role="auditor")
    admin_headers = {"Authorization": f"Bearer {admin_jwt}"}
    auditor_headers = {"Authorization": f"Bearer {auditor_jwt}"}
    support_headers = {"X-API-Key": api_keys["support-agent"]}
    refund_headers = {"X-API-Key": api_keys["refund-agent"]}

    # Unauthenticated, agent API key on admin route, and auditor JWT are all rejected
    for admin_path in ("/api/queries", "/api/queries/1", "/api/audit-logs", "/api/audit-logs/1"):
        assert client.get(admin_path).status_code == 401
        assert client.get(admin_path, headers=support_headers).status_code == 401
        assert client.get(admin_path, headers=auditor_headers).status_code == 403

    # POST /api/queries/evaluate rejects missing key and admin JWT (requires agent API key)
    assert client.post("/api/queries/evaluate", json={"sql": "SELECT id FROM orders"}).status_code == 401
    assert (
        client.post(
            "/api/queries/evaluate",
            headers=admin_headers,
            json={"sql": "SELECT id FROM orders"},
        ).status_code
        == 401
    )

    window_start = datetime.now(timezone.utc) - timedelta(minutes=1)

    # Generate LOW (0), MEDIUM (25), HIGH (50), and CRITICAL (100) queries
    # 1. LOW (0): support-agent filtered SELECT on orders -> ALLOW
    client.post(
        "/api/queries/evaluate",
        headers=support_headers,
        json={"sql": "SELECT id, order_status FROM orders WHERE id = ?", "params": [1]},
    )
    # 2. MEDIUM (25): refund-agent filtered UPDATE on refunds -> ALLOW
    client.post(
        "/api/queries/evaluate",
        headers=refund_headers,
        json={"sql": "UPDATE refunds SET amount = ? WHERE id = ?", "params": [20.0, 1]},
    )
    # 3. HIGH (50): support-agent SELECT on customers without WHERE + LIMIT -> BLOCK
    client.post(
        "/api/queries/evaluate",
        headers=support_headers,
        json={"sql": "SELECT id, email FROM customers LIMIT 5"},
    )
    # 4. CRITICAL (100): support-agent DELETE FROM customers without WHERE -> BLOCK
    client.post(
        "/api/queries/evaluate",
        headers=support_headers,
        json={"sql": "DELETE FROM customers"},
    )

    window_end = datetime.now(timezone.utc) + timedelta(minutes=1)

    # Pagination on /api/queries
    q_p1 = client.get("/api/queries?skip=0&limit=2", headers=admin_headers).json()
    q_p2 = client.get("/api/queries?skip=2&limit=2", headers=admin_headers).json()
    assert q_p1["total"] == 4 and len(q_p1["items"]) == 2
    assert q_p2["total"] == 4 and len(q_p2["items"]) == 2
    assert {i["id"] for i in q_p1["items"]}.isdisjoint({i["id"] for i in q_p2["items"]})

    # Filter by agent name, decision, risk, and date range on /api/queries
    sup_only = client.get("/api/queries?agent=support-agent", headers=admin_headers).json()
    assert sup_only["total"] == 3

    crit_only = client.get("/api/queries?decision=BLOCK&risk=CRITICAL", headers=admin_headers).json()
    assert crit_only["total"] == 1
    assert crit_only["items"][0]["risk_category"] == "CRITICAL"

    in_range = client.get(
        "/api/queries",
        params={
            "start_date": window_start.isoformat(),
            "end_date": window_end.isoformat(),
        },
        headers=admin_headers,
    )
    assert in_range.status_code == 200
    assert in_range.json()["total"] == 4

    future_range = client.get(
        "/api/queries",
        params={"start_date": (window_end + timedelta(hours=1)).isoformat()},
        headers=admin_headers,
    )
    assert future_range.status_code == 200
    assert future_range.json()["total"] == 0

    # Filters & pagination on /api/audit-logs
    aud_sup_block = client.get(
        "/api/audit-logs",
        params={
            "agent": "support-agent",
            "decision": "BLOCK",
            "risk": "HIGH",
            "start_date": window_start.isoformat(),
            "end_date": window_end.isoformat(),
        },
        headers=admin_headers,
    )
    assert aud_sup_block.status_code == 200
    assert aud_sup_block.json()["total"] == 1
    assert aud_sup_block.json()["items"][0]["agent_name"] == "support-agent"

    # 404 on non-existent IDs
    assert client.get("/api/queries/999999", headers=admin_headers).status_code == 404
    assert client.get("/api/audit-logs/999999", headers=admin_headers).status_code == 404
