"""Phase 7 test suite: Human-in-the-loop approval workflow, SHA-256 SQL+params binding, single-use, expiry, self-approval block, and agent polling."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets
import sys
from typing import Dict

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.config import get_settings  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    ApprovalRequest,
    AuditLog,
    DatabaseConnection,
    Policy,
    QueryRequest,
    User,
)
from app.security.jwt import create_access_token  # noqa: E402
from app.security.passwords import hash_password  # noqa: E402
from app.seed_agents import seed_example_agents  # noqa: E402
from app.seed_policies import ensure_demo_database_connection  # noqa: E402
from app.services.approval_service import (  # noqa: E402
    approve_approval_request,
    execute_query_request_with_approval_guard,
)
from app.services.db_adapter import execute_parameterized_query  # noqa: E402
from demo.seed_delivery_db import seed_demo_database  # noqa: E402


def _seed_user_token(db_session: Session, *, role: str = "admin") -> tuple[User, str]:
    username = f"p7_{role}_{secrets.token_hex(4)}"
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


def _read_refund_amount(demo_url: str, refund_id: int = 1) -> float:
    res = execute_parameterized_query(
        demo_url,
        "SELECT id, amount FROM refunds WHERE id = ?",
        [refund_id],
        allowed_operations={"SELECT"},
        allowed_tables={"refunds"},
        read_only=True,
    )
    return float(res.rows[0]["amount"])


@pytest.fixture()
def phase7_env(
    tmp_path: Path,
    db_session: Session,
) -> tuple[str, DatabaseConnection, Dict[str, str], Dict[str, Agent]]:
    """Seed an isolated temporary demo DB + the 3 example agents and policies."""
    demo_file = tmp_path / "phase7_delivery_demo.db"
    demo_url = f"sqlite:///{demo_file}"
    seed_demo_database(demo_url)

    db_conn = ensure_demo_database_connection(
        db_session,
        connection_name="delivery-demo",
        demo_database_url=demo_url,
    )
    summary = seed_example_agents(db_session, database_connection=db_conn)
    return demo_url, db_conn, summary.newly_issued_api_keys, summary.agents_by_name


# ---------------------------------------------------------------------------
# 1. Auth Guards, Self-Approval Block & Wrong Agent Polling Another's Request
# ---------------------------------------------------------------------------


def test_approvals_auth_guards_self_approval_blocked_and_cross_agent_polling_rejected(
    client: TestClient,
    db_session: Session,
    phase7_env: tuple[str, DatabaseConnection, Dict[str, str], Dict[str, Agent]],
) -> None:
    """Admin JWT required on /api/approvals; agent cannot approve its own request; agent cannot poll another agent's query."""
    demo_url, _db_conn, api_keys, agents = phase7_env
    _admin, admin_jwt = _seed_user_token(db_session, role="admin")
    _auditor, auditor_jwt = _seed_user_token(db_session, role="auditor")

    admin_headers = {"Authorization": f"Bearer {admin_jwt}"}
    auditor_headers = {"Authorization": f"Bearer {auditor_jwt}"}
    refund_headers = {"X-API-Key": api_keys["refund-agent"]}
    support_headers = {"X-API-Key": api_keys["support-agent"]}

    original_amt = _read_refund_amount(demo_url, 1)

    # Create a pending REQUIRE_APPROVAL request by refund-agent
    pending_resp = client.post(
        "/api/queries/evaluate",
        headers=refund_headers,
        json={
            "sql": "UPDATE refunds SET amount = ? WHERE id = ?",
            "params": [320.0, 1],
        },
    )
    assert pending_resp.status_code == 202
    query_id = pending_resp.json()["query_request_id"]
    approval_id = pending_resp.json()["approval_request_id"]

    # 1. 401 without admin JWT & 403 for auditor on all /api/approvals endpoints
    for method, path in [
        ("GET", "/api/approvals"),
        ("GET", f"/api/approvals/{approval_id}"),
        ("POST", f"/api/approvals/{approval_id}/approve"),
        ("POST", f"/api/approvals/{approval_id}/reject"),
    ]:
        assert client.request(method, path).status_code == 401
        assert client.request(method, path, headers=auditor_headers).status_code == 403

    # 2. Agent attempting self-approval via HTTP API key (X-API-Key or Bearer) is rejected with 401
    assert (
        client.post(
            f"/api/approvals/{approval_id}/approve",
            headers=refund_headers,
        ).status_code
        == 401
    )
    assert (
        client.post(
            f"/api/approvals/{approval_id}/approve",
            headers={"Authorization": f"Bearer {api_keys['refund-agent']}"},
        ).status_code
        == 401
    )

    # 3. Direct service-level self-approval guard also blocks Agent actor & writes SELF_APPROVAL_BLOCKED audit row
    with pytest.raises(HTTPException) as self_exc:
        approve_approval_request(
            db_session,
            approval_id=approval_id,
            reviewer=agents["refund-agent"],
        )
    assert self_exc.value.status_code == 403

    # 4. Unapproved execution guard blocks execution before approval
    with pytest.raises(HTTPException) as unapproved_exc:
        execute_query_request_with_approval_guard(db_session, query_id)
    assert unapproved_exc.value.status_code == 409
    assert _read_refund_amount(demo_url, 1) == original_amt

    # 5. Requesting agent CAN poll its own status; ANOTHER agent polling it is blocked with 403
    own_poll = client.get(f"/api/queries/{query_id}/status", headers=refund_headers)
    assert own_poll.status_code == 200
    assert own_poll.json()["approval_status"] == "PENDING"
    assert own_poll.json()["executed"] is False

    wrong_agent_poll = client.get(
        f"/api/queries/{query_id}/status",
        headers=support_headers,
    )
    assert wrong_agent_poll.status_code == 403

    # Admin JWT cannot be used as an agent key on /status; missing key returns 401
    assert client.get(f"/api/queries/{query_id}/status").status_code == 401
    assert client.get(f"/api/queries/{query_id}/status", headers=admin_headers).status_code == 401

    audit_events = {
        r.event_type for r in db_session.execute(select(AuditLog)).scalars().all()
    }
    assert "SELF_APPROVAL_BLOCKED" in audit_events
    assert "UNAPPROVED_EXECUTION_BLOCKED" in audit_events
    assert "CROSS_AGENT_STATUS_DENIED" in audit_events


# ---------------------------------------------------------------------------
# 2. Approve, Execute Once, Single-Use / Reuse & Double-Approval Blocked
# ---------------------------------------------------------------------------


def test_approve_executes_once_and_blocks_double_approval_or_reuse(
    client: TestClient,
    db_session: Session,
    phase7_env: tuple[str, DatabaseConnection, Dict[str, str], Dict[str, Agent]],
) -> None:
    """Approving executes through db_adapter once, updates query_request + audit_logs, and blocks double-approve or reuse."""
    demo_url, _db_conn, api_keys, _agents = phase7_env
    _admin, admin_jwt = _seed_user_token(db_session, role="admin")
    admin_headers = {"Authorization": f"Bearer {admin_jwt}"}
    refund_headers = {"X-API-Key": api_keys["refund-agent"]}

    original_amt = _read_refund_amount(demo_url, 1)
    assert original_amt != 285.5

    eval_resp = client.post(
        "/api/queries/evaluate",
        headers=refund_headers,
        json={
            "sql": "UPDATE refunds SET amount = ? WHERE id = ?",
            "params": [285.5, 1],
        },
    )
    assert eval_resp.status_code == 202
    query_id = eval_resp.json()["query_request_id"]
    approval_id = eval_resp.json()["approval_request_id"]

    # Still NOT executed before approval
    assert _read_refund_amount(demo_url, 1) == original_amt

    # Approve with optional note and exact SQL confirmation
    approve_resp = client.post(
        f"/api/approvals/{approval_id}/approve",
        headers=admin_headers,
        json={
            "note": "Approved high-value refund ticket #901",
            "expected_sql": "UPDATE refunds SET amount = ? WHERE id = ?",
        },
    )
    assert approve_resp.status_code == 200, approve_resp.text
    approved_body = approve_resp.json()
    assert approved_body["status"] == "APPROVED"
    assert approved_body["execution_status"] == "EXECUTED"
    assert approved_body["review_comment"] == "Approved high-value refund ticket #901"
    assert approved_body["execution_result"]["rows_affected"] == 1

    # Target demo DB copy is now updated!
    assert _read_refund_amount(demo_url, 1) == 285.5

    # Agent status poll reflects APPROVED + EXECUTED
    polled = client.get(f"/api/queries/{query_id}/status", headers=refund_headers)
    assert polled.status_code == 200
    assert polled.json()["executed"] is True
    assert polled.json()["execution_status"] == "EXECUTED"
    assert polled.json()["approval_status"] == "APPROVED"
    assert polled.json()["rows_affected"] == 1

    # Double approval on the same approval_id is refused with 409
    # (Even if someone mutates DB back to 10.0 to check whether a 2nd call touches DB, it NEVER runs again!)
    execute_parameterized_query(
        demo_url,
        "UPDATE refunds SET amount = ? WHERE id = ?",
        [10.0, 1],
        allowed_operations={"UPDATE"},
        allowed_tables={"refunds"},
        read_only=False,
    )
    second_approve = client.post(
        f"/api/approvals/{approval_id}/approve",
        headers=admin_headers,
    )
    assert second_approve.status_code == 409
    assert _read_refund_amount(demo_url, 1) == 10.0

    # Rejecting an already-approved request is also refused with 409
    reject_after_approve = client.post(
        f"/api/approvals/{approval_id}/reject",
        headers=admin_headers,
    )
    assert reject_after_approve.status_code == 409

    # Single-use: re-submitting the identical SQL + params via /evaluate requires a NEW approval
    repeat_eval = client.post(
        "/api/queries/evaluate",
        headers=refund_headers,
        json={
            "sql": "UPDATE refunds SET amount = ? WHERE id = ?",
            "params": [285.5, 1],
        },
    )
    assert repeat_eval.status_code == 202
    assert repeat_eval.json()["approval_request_id"] != approval_id
    assert repeat_eval.json()["executed"] is False
    assert _read_refund_amount(demo_url, 1) == 10.0


# ---------------------------------------------------------------------------
# 3. Tampered SQL / Params, Expired Approval & Rejected Approval Never Execute
# ---------------------------------------------------------------------------


def test_tampered_sql_or_params_expired_and_rejected_approvals_never_execute_and_write_audit_rows(
    client: TestClient,
    db_session: Session,
    phase7_env: tuple[str, DatabaseConnection, Dict[str, str], Dict[str, Agent]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tampered SQL/params, expired approvals, and rejected approvals never execute and record audit rows."""
    demo_url, db_conn, api_keys, agents = phase7_env
    _admin, admin_jwt = _seed_user_token(db_session, role="admin")
    admin_headers = {"Authorization": f"Bearer {admin_jwt}"}
    refund_headers = {"X-API-Key": api_keys["refund-agent"]}

    baseline_amt = _read_refund_amount(demo_url, 1)

    # --- Case 1: Tampered SQL in DB invalidates bound sql_params_hash ---
    r_tamper_sql = client.post(
        "/api/queries/evaluate",
        headers=refund_headers,
        json={
            "sql": "UPDATE refunds SET amount = ? WHERE id = ?",
            "params": [210.0, 1],
        },
    ).json()
    qr_tamper_sql = db_session.execute(
        select(QueryRequest).where(QueryRequest.id == r_tamper_sql["query_request_id"])
    ).scalar_one()
    qr_tamper_sql.raw_sql = "UPDATE refunds SET amount = ?, reason = ? WHERE id = ?"
    qr_tamper_sql.parameters = {"positional": [9999.0, "tampered", 1]}
    db_session.commit()

    tamper_sql_resp = client.post(
        f"/api/approvals/{r_tamper_sql['approval_request_id']}/approve",
        headers=admin_headers,
    )
    assert tamper_sql_resp.status_code == 409
    assert _read_refund_amount(demo_url, 1) == baseline_amt

    # --- Case 2: Tampered bound parameter value (same SQL string!) invalidates bound hash ---
    r_tamper_param = client.post(
        "/api/queries/evaluate",
        headers=refund_headers,
        json={
            "sql": "UPDATE refunds SET amount = ? WHERE id = ?",
            "params": [220.0, 1],
        },
    ).json()
    qr_tamper_param = db_session.execute(
        select(QueryRequest).where(QueryRequest.id == r_tamper_param["query_request_id"])
    ).scalar_one()
    qr_tamper_param.parameters = {"positional": [50000.0, 1]}
    db_session.commit()

    tamper_param_resp = client.post(
        f"/api/approvals/{r_tamper_param['approval_request_id']}/approve",
        headers=admin_headers,
    )
    assert tamper_param_resp.status_code == 409
    assert _read_refund_amount(demo_url, 1) == baseline_amt

    # --- Case 3: Expired approval (configurable APPROVAL_EXPIRY_MINUTES) ---
    monkeypatch.setenv("APPROVAL_EXPIRY_MINUTES", "5")
    get_settings.cache_clear()

    r_exp = client.post(
        "/api/queries/evaluate",
        headers=refund_headers,
        json={
            "sql": "UPDATE refunds SET amount = ? WHERE id = ?",
            "params": [230.0, 1],
        },
    ).json()
    exp_approval = db_session.execute(
        select(ApprovalRequest).where(ApprovalRequest.id == r_exp["approval_request_id"])
    ).scalar_one()
    exp_approval.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    db_session.commit()

    expired_approve = client.post(
        f"/api/approvals/{r_exp['approval_request_id']}/approve",
        headers=admin_headers,
    )
    assert expired_approve.status_code == 409
    assert _read_refund_amount(demo_url, 1) == baseline_amt

    expired_detail = client.get(
        f"/api/approvals/{r_exp['approval_request_id']}",
        headers=admin_headers,
    )
    assert expired_detail.status_code == 200
    assert expired_detail.json()["status"] == "EXPIRED"

    # --- Case 4: Rejected approval can never run or be approved/rejected again ---
    r_rej = client.post(
        "/api/queries/evaluate",
        headers=refund_headers,
        json={
            "sql": "UPDATE refunds SET amount = ? WHERE id = ?",
            "params": [240.0, 1],
        },
    ).json()
    reject_resp = client.post(
        f"/api/approvals/{r_rej['approval_request_id']}/reject",
        headers=admin_headers,
        json={"note": "Refund policy documentation missing"},
    )
    assert reject_resp.status_code == 200
    assert reject_resp.json()["status"] == "REJECTED"
    assert reject_resp.json()["execution_status"] == "REJECTED"
    assert _read_refund_amount(demo_url, 1) == baseline_amt

    # Cannot approve or reject again after rejection
    assert (
        client.post(
            f"/api/approvals/{r_rej['approval_request_id']}/approve",
            headers=admin_headers,
        ).status_code
        == 409
    )
    assert (
        client.post(
            f"/api/approvals/{r_rej['approval_request_id']}/reject",
            headers=admin_headers,
        ).status_code
        == 409
    )

    # --- Case 5: Post-approval execution error sanitizes SQL, credentials & stack traces ---
    db_session.add(
        Policy(
            name="refund-agent-require-approval-insert",
            description="Require approval for INSERT into refunds",
            agent_id=agents["refund-agent"].id,
            database_connection_id=db_conn.id,
            effect="REQUIRE_APPROVAL",
            priority=400,
            allowed_operations=["INSERT"],
            target_tables=["refunds"],
            conditions={},
            is_active=True,
        )
    )
    db_session.commit()

    r_fk_fail = client.post(
        "/api/queries/evaluate",
        headers=refund_headers,
        json={
            "sql": "INSERT INTO refunds (order_id, payment_id, amount, reason, refund_status, requested_at) VALUES (?, ?, ?, ?, ?, ?)",
            "params": [999999, 1, 150.0, "SECRET_REFUND_NOTE_7722", "requested", "2026-11-30T00:00:00Z"],
        },
    ).json()
    fk_approve_resp = client.post(
        f"/api/approvals/{r_fk_fail['approval_request_id']}/approve",
        headers=admin_headers,
    )
    assert fk_approve_resp.status_code == 400
    assert "SECRET_REFUND_NOTE_7722" not in fk_approve_resp.text
    assert "INSERT INTO refunds" not in fk_approve_resp.text
    assert "Traceback" not in fk_approve_resp.text
    assert demo_url not in fk_approve_resp.text

    # --- Status filter & pagination on GET /api/approvals ---
    all_approvals = client.get("/api/approvals?skip=0&limit=2", headers=admin_headers)
    assert all_approvals.status_code == 200
    assert all_approvals.json()["total"] == 5
    assert len(all_approvals.json()["items"]) == 2

    expired_only = client.get("/api/approvals?status=EXPIRED", headers=admin_headers)
    assert expired_only.status_code == 200
    assert expired_only.json()["total"] == 1

    rejected_only = client.get("/api/approvals?status=REJECTED", headers=admin_headers)
    assert rejected_only.status_code == 200
    assert rejected_only.json()["total"] == 3

    # --- Verify audit rows exist for EVERY outcome with zero secrets ---
    audit_rows = db_session.execute(select(AuditLog)).scalars().all()
    event_types = {r.event_type for r in audit_rows}
    for required_event in (
        "QUERY_APPROVAL_REQUIRED",
        "APPROVAL_TAMPER_DETECTED",
        "APPROVAL_EXPIRED",
        "APPROVAL_REJECTED",
        "APPROVAL_REUSE_BLOCKED",
        "APPROVAL_EXECUTION_FAILED",
    ):
        assert required_event in event_types, f"Missing audit event {required_event}"

    audit_blob = json.dumps(
        [{"reason": r.reason, "details": r.details} for r in audit_rows]
    )
    for raw_key in api_keys.values():
        assert raw_key not in audit_blob
    assert db_conn.encrypted_connection_url not in audit_blob
    assert demo_url not in audit_blob
