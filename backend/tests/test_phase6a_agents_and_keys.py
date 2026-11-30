"""Phase 6A test suite: Agents CRUD, one-time API keys, Argon2id + prefix lookup, revocation/rotation, get_current_agent dependency, and seed_agents."""

import json
import logging
import re
import secrets
from typing import Dict

from fastapi import Depends
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.main import create_app
from app.models import Agent, AuditLog, DatabaseConnection, Policy, User
from app.security import (
    API_KEY_LOOKUP_PREFIX_LENGTH,
    authenticate_agent_by_api_key,
    evaluate_agent_query_policy,
    get_current_agent,
    validate_sql,
)
from app.security.encryption import encrypt_connection_url
from app.security.jwt import create_access_token
from app.security.passwords import hash_password
from app.seed_agents import main as seed_agents_cli_main, seed_example_agents


def _seed_user_and_token(db_session: Session, *, role: str = "admin") -> tuple[User, str]:
    username = f"{role}_{secrets.token_hex(4)}"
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


def _seed_db_connection(db_session: Session, *, name: str = "orders-db") -> DatabaseConnection:
    conn = DatabaseConnection(
        name=name,
        description="Test SQLite connection",
        database_type="sqlite",
        encrypted_connection_url=encrypt_connection_url("sqlite:///./tmp_orders.db"),
        sensitive_tables=["customers", "payments", "drivers"],
        is_active=True,
    )
    db_session.add(conn)
    db_session.commit()
    db_session.refresh(conn)
    return conn


# ---------------------------------------------------------------------------
# 1. Admin JWT & Role Enforcement on /api/agents
# ---------------------------------------------------------------------------


def test_agents_routes_require_admin_jwt_and_reject_missing_or_auditor_tokens(
    client: TestClient,
    db_session: Session,
) -> None:
    """All /api/agents routes return 401 without JWT and 403 for non-admin roles."""
    _auditor, auditor_token = _seed_user_and_token(db_session, role="auditor")
    auditor_headers = {"Authorization": f"Bearer {auditor_token}"}

    protected_endpoints = [
        ("GET", "/api/agents", None),
        ("POST", "/api/agents", {"name": "unauth-agent"}),
        ("GET", "/api/agents/1", None),
        ("PATCH", "/api/agents/1", {"description": "blocked"}),
        ("POST", "/api/agents/1/revoke-key", None),
        ("POST", "/api/agents/1/rotate-key", None),
        ("DELETE", "/api/agents/1", None),
    ]

    for method, path, body in protected_endpoints:
        kwargs = {"json": body} if body is not None else {}
        unauth_resp = client.request(method, path, **kwargs)
        assert unauth_resp.status_code == 401, f"Expected 401 on {method} {path}"

        auditor_resp = client.request(method, path, headers=auditor_headers, **kwargs)
        assert auditor_resp.status_code == 403, f"Expected 403 for auditor on {method} {path}"


# ---------------------------------------------------------------------------
# 2. One-Time API Key, Argon2id Hash + Prefix Storage, CRUD, Logs & Non-Leakage
# ---------------------------------------------------------------------------


def test_agent_key_shown_once_stored_hashed_with_prefix_and_never_in_list_get_patch_or_logs(
    client: TestClient,
    db_session: Session,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """API key is shown ONCE on POST /api/agents, stored as Argon2id hash + prefix, and never leaked in responses or logs."""
    _admin, admin_token = _seed_user_and_token(db_session, role="admin")
    headers = {"Authorization": f"Bearer {admin_token}"}
    db_conn = _seed_db_connection(db_session)

    caplog.set_level(logging.DEBUG)

    # Caller cannot supply a custom api_key or api_key_hash
    custom_key_attempt = client.post(
        "/api/agents",
        headers=headers,
        json={"name": "forged-key-agent", "api_key": "avx_custom_attacker_key_1234567890"},
    )
    assert custom_key_attempt.status_code == 422

    # Invalid SQLite internal table names rejected
    bad_table_resp = client.post(
        "/api/agents",
        headers=headers,
        json={"name": "bad-table-agent", "allowed_tables": ["sqlite_master"]},
    )
    assert bad_table_resp.status_code == 422

    # Create agent -> returns random api_key ONCE
    create_resp = client.post(
        "/api/agents",
        headers=headers,
        json={
            "name": "analytics-agent",
            "description": "Read-only reporting agent",
            "access_mode": "read_only",
            "allowed_tables": ["orders", "products"],
            "denied_tables": ["customers", "payments"],
            "database_connection_id": db_conn.id,
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    created_body = create_resp.json()
    agent_id = created_body["id"]
    raw_key = created_body["api_key"]

    assert raw_key.startswith("avx_")
    assert len(raw_key) >= 40
    assert created_body["api_key_prefix"] == raw_key[:API_KEY_LOOKUP_PREFIX_LENGTH]
    assert created_body["is_key_revoked"] is False
    assert "api_key_hash" not in created_body

    # Duplicate agent name rejected with 409
    dup_resp = client.post(
        "/api/agents",
        headers=headers,
        json={"name": "analytics-agent"},
    )
    assert dup_resp.status_code == 409

    # DB stores strictly prefix + Argon2id hash (never raw_key)
    db_row = db_session.execute(select(Agent).where(Agent.id == agent_id)).scalar_one()
    assert db_row.api_key_prefix == raw_key[:API_KEY_LOOKUP_PREFIX_LENGTH]
    assert db_row.api_key_hash.startswith("$argon2id$")
    assert raw_key != db_row.api_key_hash
    assert raw_key not in db_row.api_key_hash

    # GET /api/agents/{id} NEVER returns api_key or api_key_hash
    get_resp = client.get(f"/api/agents/{agent_id}", headers=headers)
    assert get_resp.status_code == 200
    get_json = get_resp.json()
    assert "api_key" not in get_json
    assert "api_key_hash" not in get_json
    assert raw_key not in get_resp.text
    assert db_row.api_key_hash not in get_resp.text

    # GET /api/agents list NEVER returns api_key or api_key_hash
    list_resp = client.get("/api/agents", headers=headers)
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1
    assert "api_key" not in list_resp.json()["items"][0]
    assert "api_key_hash" not in list_resp.json()["items"][0]
    assert raw_key not in list_resp.text
    assert db_row.api_key_hash not in list_resp.text

    # PATCH /api/agents/{id} updates fields and NEVER returns api_key or api_key_hash
    patch_resp = client.patch(
        f"/api/agents/{agent_id}",
        headers=headers,
        json={
            "description": "Updated reporting agent",
            "access_mode": "read_write",
            "allowed_tables": ["orders", "shipments"],
        },
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["access_mode"] == "read_write"
    assert patch_resp.json()["allowed_tables"] == ["orders", "shipments"]
    assert "api_key" not in patch_resp.json()
    assert raw_key not in patch_resp.text
    assert db_row.api_key_hash not in patch_resp.text

    # DELETE /api/agents/{id} deletes agent and NEVER leaks key
    del_resp = client.delete(f"/api/agents/{agent_id}", headers=headers)
    assert del_resp.status_code == 200
    assert raw_key not in del_resp.text
    assert client.get(f"/api/agents/{agent_id}", headers=headers).status_code == 404

    # Verify neither raw_key nor api_key_hash appears in application logs or audit_logs table
    assert raw_key not in caplog.text
    assert db_row.api_key_hash not in caplog.text

    audit_rows = db_session.execute(select(AuditLog)).scalars().all()
    serialized_audits = json.dumps(
        [
            {"event": r.event_type, "reason": r.reason, "details": r.details}
            for r in audit_rows
        ]
    )
    assert raw_key not in serialized_audits
    assert db_row.api_key_hash not in serialized_audits


# ---------------------------------------------------------------------------
# 3. Agent-Auth Dependency: Wrong, Unknown, Revoked, Inactive & Rotated Keys
# ---------------------------------------------------------------------------


def test_agent_auth_dependency_revocation_rotation_and_single_generic_401(
    db_session: Session,
) -> None:
    """get_current_agent identifies valid agents and rejects unknown, wrong, revoked, or inactive keys with one generic 401."""
    _admin, admin_token = _seed_user_and_token(db_session, role="admin")
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    db_conn = _seed_db_connection(db_session, name="agent-auth-db")

    app = create_app()

    @app.get("/api/_test/agent-whoami")
    def _agent_whoami(current_agent: Agent = Depends(get_current_agent)) -> dict:
        return {"id": current_agent.id, "name": current_agent.name}

    with TestClient(app, client=("127.0.0.1", 50000)) as local_client:
        created = local_client.post(
            "/api/agents",
            headers=admin_headers,
            json={
                "name": "worker-agent",
                "access_mode": "read_only",
                "allowed_tables": ["orders"],
                "database_connection_id": db_conn.id,
            },
        ).json()
        agent_id = created["id"]
        valid_key = created["api_key"]

        # Valid key succeeds via both X-API-Key and Authorization: Bearer
        ok_header = local_client.get(
            "/api/_test/agent-whoami",
            headers={"X-API-Key": valid_key},
        )
        assert ok_header.status_code == 200
        assert ok_header.json() == {"id": agent_id, "name": "worker-agent"}

        ok_bearer = local_client.get(
            "/api/_test/agent-whoami",
            headers={"Authorization": f"Bearer {valid_key}"},
        )
        assert ok_bearer.status_code == 200
        assert ok_bearer.json() == {"id": agent_id, "name": "worker-agent"}

        # Missing key, malformed key, unknown prefix, and wrong secret with SAME prefix
        same_prefix_wrong_secret = (
            valid_key[:API_KEY_LOOKUP_PREFIX_LENGTH] + secrets.token_urlsafe(24)
        )
        unknown_prefix_key = f"avx_{secrets.token_urlsafe(32)}"

        missing_resp = local_client.get("/api/_test/agent-whoami")
        malformed_resp = local_client.get(
            "/api/_test/agent-whoami", headers={"X-API-Key": "not-an-avx-key"}
        )
        unknown_resp = local_client.get(
            "/api/_test/agent-whoami", headers={"X-API-Key": unknown_prefix_key}
        )
        wrong_secret_resp = local_client.get(
            "/api/_test/agent-whoami", headers={"X-API-Key": same_prefix_wrong_secret}
        )

        expected_401_body = {"detail": "Invalid, inactive, or revoked agent API key"}
        for bad_resp in (missing_resp, malformed_resp, unknown_resp, wrong_secret_resp):
            assert bad_resp.status_code == 401
            assert bad_resp.json() == expected_401_body

        # Inactive agent rejected with the EXACT SAME generic 401
        assert (
            local_client.patch(
                f"/api/agents/{agent_id}",
                headers=admin_headers,
                json={"is_active": False},
            ).status_code
            == 200
        )
        inactive_resp = local_client.get(
            "/api/_test/agent-whoami", headers={"X-API-Key": valid_key}
        )
        assert inactive_resp.status_code == 401
        assert inactive_resp.json() == expected_401_body

        # Re-enable agent -> valid_key works again
        local_client.patch(
            f"/api/agents/{agent_id}",
            headers=admin_headers,
            json={"is_active": True},
        )
        assert (
            local_client.get(
                "/api/_test/agent-whoami", headers={"X-API-Key": valid_key}
            ).status_code
            == 200
        )

        # Revoke key -> rejected with the EXACT SAME generic 401
        revoke_resp = local_client.post(
            f"/api/agents/{agent_id}/revoke-key",
            headers=admin_headers,
        )
        assert revoke_resp.status_code == 200
        assert revoke_resp.json()["is_key_revoked"] is True
        assert "api_key" not in revoke_resp.json()

        revoked_attempt = local_client.get(
            "/api/_test/agent-whoami", headers={"X-API-Key": valid_key}
        )
        assert revoked_attempt.status_code == 401
        assert revoked_attempt.json() == expected_401_body

        # Rotate key -> returns new key ONCE, old key still rejected, new key works, GET hides new key
        rotate_resp = local_client.post(
            f"/api/agents/{agent_id}/rotate-key",
            headers=admin_headers,
        )
        assert rotate_resp.status_code == 200
        rotated_key = rotate_resp.json()["api_key"]
        assert rotated_key != valid_key
        assert rotate_resp.json()["is_key_revoked"] is False

        assert (
            local_client.get(
                "/api/_test/agent-whoami", headers={"X-API-Key": valid_key}
            ).status_code
            == 401
        )
        assert (
            local_client.get(
                "/api/_test/agent-whoami", headers={"X-API-Key": rotated_key}
            ).status_code
            == 200
        )

        after_rotate_get = local_client.get(
            f"/api/agents/{agent_id}",
            headers=admin_headers,
        )
        assert "api_key" not in after_rotate_get.json()
        assert rotated_key not in after_rotate_get.text


# ---------------------------------------------------------------------------
# 4. Pagination & Filters on GET /api/agents
# ---------------------------------------------------------------------------


def test_agents_list_pagination_and_filters(
    client: TestClient,
    db_session: Session,
) -> None:
    """GET /api/agents supports skip/limit pagination plus is_active and database_connection_id filters."""
    _admin, admin_token = _seed_user_and_token(db_session, role="admin")
    headers = {"Authorization": f"Bearer {admin_token}"}
    db1 = _seed_db_connection(db_session, name="db-one")
    db2 = _seed_db_connection(db_session, name="db-two")

    issued_keys = []
    for idx in range(5):
        resp = client.post(
            "/api/agents",
            headers=headers,
            json={
                "name": f"paged-agent-{idx}",
                "access_mode": "read_only",
                "database_connection_id": db1.id if idx < 3 else db2.id,
                "is_active": idx != 4,
            },
        )
        assert resp.status_code == 201
        issued_keys.append(resp.json()["api_key"])

    page1 = client.get("/api/agents?skip=0&limit=2", headers=headers).json()
    page2 = client.get("/api/agents?skip=2&limit=2", headers=headers).json()
    page3 = client.get("/api/agents?skip=4&limit=2", headers=headers).json()

    assert page1["total"] == 5 and page1["skip"] == 0 and page1["limit"] == 2
    assert [item["name"] for item in page1["items"]] == ["paged-agent-0", "paged-agent-1"]
    assert [item["name"] for item in page2["items"]] == ["paged-agent-2", "paged-agent-3"]
    assert [item["name"] for item in page3["items"]] == ["paged-agent-4"]

    active_only = client.get("/api/agents?is_active=true", headers=headers).json()
    assert active_only["total"] == 4

    db2_only = client.get(
        f"/api/agents?database_connection_id={db2.id}",
        headers=headers,
    ).json()
    assert db2_only["total"] == 2
    assert {item["name"] for item in db2_only["items"]} == {"paged-agent-3", "paged-agent-4"}

    blob = json.dumps([page1, page2, page3, active_only, db2_only])
    for secret_key in issued_keys:
        assert secret_key not in blob


# ---------------------------------------------------------------------------
# 5. Seed Script for Example Agents Linked to Seeded Policies
# ---------------------------------------------------------------------------


def test_seed_agents_cli_prints_each_key_once_links_policies_and_authenticates(
    db_session: Session,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """seed_agents seeds support-agent, refund-agent, and inventory-agent, prints each key once, and links policies."""
    # Pre-seed an unlinked policy with agent_id=None to verify linking of pre-existing policies too
    db_conn = _seed_db_connection(db_session, name="delivery-demo")
    preexisting_policy = Policy(
        name="support-agent-custom-extra-read",
        description="Pre-existing support policy awaiting agent linkage",
        agent_id=None,
        database_connection_id=db_conn.id,
        effect="ALLOW",
        priority=120,
        allowed_operations=["SELECT"],
        target_tables=["orders"],
        conditions={},
        is_active=True,
    )
    db_session.add(preexisting_policy)
    db_session.commit()

    # 1st run: creates all 3 agents, prints each key once, links policies
    assert seed_agents_cli_main([]) == 0
    first_output = capsys.readouterr().out

    printed_keys: Dict[str, str] = {}
    for agent_name in ("support-agent", "refund-agent", "inventory-agent"):
        match = re.search(rf"{re.escape(agent_name)}:\s+(avx_[A-Za-z0-9_-]+)", first_output)
        assert match is not None, f"Expected one-time API key printed for {agent_name}"
        printed_keys[agent_name] = match.group(1)

    db_session.expire_all()
    for agent_name, raw_key in printed_keys.items():
        authenticated = authenticate_agent_by_api_key(db_session, raw_key)
        assert authenticated is not None
        assert authenticated.name == agent_name

        linked_policies = (
            db_session.execute(select(Policy).where(Policy.agent_id == authenticated.id))
            .scalars()
            .all()
        )
        assert len(linked_policies) >= 2

    # Pre-existing policy was linked to support-agent
    support_agent = authenticate_agent_by_api_key(db_session, printed_keys["support-agent"])
    assert support_agent is not None
    db_session.refresh(preexisting_policy)
    assert preexisting_policy.agent_id == support_agent.id

    # Linked policies evaluate cleanly through Phase 5 policy engine
    target_db = db_session.execute(
        select(DatabaseConnection).where(
            DatabaseConnection.id == support_agent.database_connection_id
        )
    ).scalar_one()
    val_res = validate_sql("SELECT id, order_status FROM orders WHERE id = ?", [42])
    pol_res = evaluate_agent_query_policy(
        db_session,
        agent=support_agent,
        validation_result=val_res,
        target_database=target_db,
        params=[42],
    )
    assert pol_res.decision == "ALLOW"

    # 2nd run: idempotent — never prints existing keys again
    assert seed_agents_cli_main([]) == 0
    second_output = capsys.readouterr().out
    for raw_key in printed_keys.values():
        assert raw_key not in second_output

    # Direct helper check with rotate_existing_keys=True rotates and returns fresh keys
    rotated_summary = seed_example_agents(db_session, rotate_existing_keys=True)
    assert set(rotated_summary.newly_issued_api_keys.keys()) == {
        "support-agent",
        "refund-agent",
        "inventory-agent",
    }
    for agent_name, old_key in printed_keys.items():
        assert authenticate_agent_by_api_key(db_session, old_key) is None
        new_key = rotated_summary.newly_issued_api_keys[agent_name]
        assert authenticate_agent_by_api_key(db_session, new_key) is not None
