"""Phase 5 test suite: Default-deny policy engine, transparent risk engine, example agent seeding, and /api/policies CRUD."""

from datetime import datetime, timezone
import inspect
import secrets
from typing import Any, List, Tuple

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.domain_config import SENSITIVE_TABLES
from app.models import Agent, AuditLog, DatabaseConnection, Policy, User
from app.security import policy_engine, risk_engine
from app.security.encryption import encrypt_connection_url
from app.security.jwt import create_access_token
from app.security.passwords import hash_password
from app.security.policy_engine import (
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_REQUIRE_APPROVAL,
    evaluate_agent_query_policy,
    evaluate_policy,
)
from app.security.risk_engine import (
    RISK_CATEGORY_CRITICAL,
    RISK_CATEGORY_HIGH,
    RISK_CATEGORY_LOW,
    RISK_CATEGORY_MEDIUM,
    RISK_RULE_POINTS,
    assess_risk,
    classify_risk_category,
)
from app.security.sql_validator import validate_sql
from app.seed_policies import seed_example_agents_and_policies


def _create_user_with_token(db: Session, *, username: str, role: str) -> Tuple[User, str]:
    user = User(
        username=username,
        email=f"{username}@example.test",
        password_hash=hash_password(secrets.token_urlsafe(20)),
        role=role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    token, _, _ = create_access_token(user_id=user.id, role=user.role)
    return user, token


def _create_db_conn(
    db: Session,
    *,
    name: str = "delivery-test-db",
    is_active: bool = True,
    sensitive_tables: List[str] | None = None,
) -> DatabaseConnection:
    conn = DatabaseConnection(
        name=name,
        description="Test SQLite target database",
        database_type="sqlite",
        encrypted_connection_url=encrypt_connection_url("sqlite:///./data/test_target.db"),
        sensitive_tables=(
            list(sensitive_tables) if sensitive_tables is not None else sorted(SENSITIVE_TABLES)
        ),
        is_active=is_active,
    )
    db.add(conn)
    db.commit()
    db.refresh(conn)
    return conn


def _create_agent(
    db: Session,
    *,
    name: str,
    database_connection_id: int | None,
    access_mode: str = "read_write",
    allowed_tables: List[str] | None = None,
    denied_tables: List[str] | None = None,
    is_active: bool = True,
    revoked_at: datetime | None = None,
) -> Agent:
    raw_key = f"avx_{secrets.token_urlsafe(24)}"
    agent = Agent(
        name=name,
        description=f"Test agent {name}",
        api_key_prefix=raw_key[:16],
        api_key_hash=hash_password(raw_key),
        access_mode=access_mode,
        allowed_tables=list(allowed_tables) if allowed_tables is not None else ["orders"],
        denied_tables=list(denied_tables) if denied_tables is not None else [],
        database_connection_id=database_connection_id,
        is_active=is_active,
        revoked_at=revoked_at,
    )
    db.add(agent)
    db.commit()
    db.refresh(agent)
    return agent


# ---------------------------------------------------------------------------
# 1. Default Deny, Ordered Pre-Policy Guardrails & Non-Leakage of Raw SQL
# ---------------------------------------------------------------------------


def test_default_deny_with_no_policies(db_session: Session) -> None:
    """With zero policies configured, even a valid SELECT on an allowed table is BLOCK."""
    target_db = _create_db_conn(db_session)
    agent = _create_agent(
        db_session,
        name="unpolicied-agent",
        database_connection_id=target_db.id,
        access_mode="read_only",
        allowed_tables=["orders"],
    )

    sql = "SELECT id, order_status FROM orders WHERE id = ?"
    val_res = validate_sql(sql, params=[1])
    assert val_res.valid is True

    decision = evaluate_agent_query_policy(
        db_session,
        agent=agent,
        validation_result=val_res,
        target_database=target_db,
        params=[1],
    )
    assert decision.decision == DECISION_BLOCK
    assert decision.triggered_policy is None
    assert decision.reason_code == "DEFAULT_DENY_NO_POLICY"
    assert sql not in decision.reason


def test_ordered_guardrails_missing_inactive_revoked_agent_and_wrong_db(
    db_session: Session,
) -> None:
    """Verify agent existence, active flag, key revocation, DB active flag, and DB binding checks."""
    db_one = _create_db_conn(db_session, name="db-one")
    db_two = _create_db_conn(db_session, name="db-two")
    inactive_db = _create_db_conn(db_session, name="db-inactive", is_active=False)

    active_agent = _create_agent(
        db_session,
        name="bound-agent",
        database_connection_id=db_one.id,
        allowed_tables=["orders"],
    )
    inactive_agent = _create_agent(
        db_session,
        name="inactive-agent",
        database_connection_id=db_one.id,
        allowed_tables=["orders"],
        is_active=False,
    )
    revoked_agent = _create_agent(
        db_session,
        name="revoked-agent",
        database_connection_id=db_one.id,
        allowed_tables=["orders"],
        revoked_at=datetime.now(timezone.utc),
    )

    allow_all_orders = Policy(
        id=1,
        name="allow-orders",
        effect="ALLOW",
        priority=100,
        allowed_operations=["SELECT"],
        target_tables=["orders"],
        conditions={},
        is_active=True,
    )

    val_res = validate_sql("SELECT id FROM orders WHERE id = ?", params=[10])

    # 1. Missing agent
    res_missing = evaluate_policy(
        agent=None,
        validation_result=val_res,
        target_database=db_one,
        policies=[allow_all_orders],
    )
    assert res_missing.decision == DECISION_BLOCK
    assert res_missing.reason_code == "AGENT_MISSING"

    # 2. Inactive agent
    res_inactive = evaluate_policy(
        agent=inactive_agent,
        validation_result=val_res,
        target_database=db_one,
        policies=[allow_all_orders],
    )
    assert res_inactive.decision == DECISION_BLOCK
    assert res_inactive.reason_code == "AGENT_INACTIVE"

    # 3. Revoked API key
    res_revoked = evaluate_policy(
        agent=revoked_agent,
        validation_result=val_res,
        target_database=db_one,
        policies=[allow_all_orders],
    )
    assert res_revoked.decision == DECISION_BLOCK
    assert res_revoked.reason_code == "AGENT_KEY_REVOKED"

    # 4. Missing target database
    res_no_db = evaluate_policy(
        agent=active_agent,
        validation_result=val_res,
        target_database=None,
        policies=[allow_all_orders],
    )
    assert res_no_db.decision == DECISION_BLOCK
    assert res_no_db.reason_code == "DATABASE_MISSING"

    # 5. Inactive target database
    inactive_bound_agent = _create_agent(
        db_session,
        name="inactive-db-agent",
        database_connection_id=inactive_db.id,
        allowed_tables=["orders"],
    )
    res_inactive_db = evaluate_policy(
        agent=inactive_bound_agent,
        validation_result=val_res,
        target_database=inactive_db,
        policies=[allow_all_orders],
    )
    assert res_inactive_db.decision == DECISION_BLOCK
    assert res_inactive_db.reason_code == "DATABASE_INACTIVE"

    # 6. Wrong database (agent bound to db_one attempting query on db_two)
    res_wrong_db = evaluate_policy(
        agent=active_agent,
        validation_result=val_res,
        target_database=db_two,
        policies=[allow_all_orders],
    )
    assert res_wrong_db.decision == DECISION_BLOCK
    assert res_wrong_db.reason_code == "DATABASE_NOT_ALLOWED"


def test_agent_table_permissions_access_mode_and_sensitive_wildcard_protection(
    db_session: Session,
) -> None:
    """Verify denied_tables beats allowed_tables, read_only blocks writes, and '*' never unlocks sensitive tables."""
    target_db = _create_db_conn(db_session)

    # denied_tables overrides allowed_tables
    conflicted_agent = _create_agent(
        db_session,
        name="denied-override-agent",
        database_connection_id=target_db.id,
        access_mode="read_only",
        allowed_tables=["orders", "shipments"],
        denied_tables=["shipments"],
    )
    allow_policy = Policy(
        id=10,
        name="allow-all-reads",
        effect="ALLOW",
        priority=100,
        allowed_operations=["SELECT", "UPDATE"],
        target_tables=["*"],
        conditions={},
        is_active=True,
    )

    ship_val = validate_sql("SELECT id FROM shipments WHERE id = ?", params=[1])
    denied_res = evaluate_policy(
        agent=conflicted_agent,
        validation_result=ship_val,
        target_database=target_db,
        policies=[allow_policy],
    )
    assert denied_res.decision == DECISION_BLOCK
    assert denied_res.reason_code == "AGENT_TABLE_DENIED"

    # read_only agent attempting UPDATE on allowed table
    upd_val = validate_sql("UPDATE orders SET order_status = ? WHERE id = ?", params=["paid", 1])
    ro_res = evaluate_policy(
        agent=conflicted_agent,
        validation_result=upd_val,
        target_database=target_db,
        policies=[allow_policy],
    )
    assert ro_res.decision == DECISION_BLOCK
    assert ro_res.reason_code == "AGENT_ACCESS_MODE_DENIED"

    # Wildcard '*' in allowed_tables or target_tables never silently exposes sensitive tables
    wildcard_agent = _create_agent(
        db_session,
        name="wildcard-agent",
        database_connection_id=target_db.id,
        access_mode="read_only",
        allowed_tables=["*"],
    )
    cust_val = validate_sql("SELECT id, email FROM customers WHERE id = ?", params=[1])
    sens_res = evaluate_policy(
        agent=wildcard_agent,
        validation_result=cust_val,
        target_database=target_db,
        policies=[allow_policy],
    )
    assert sens_res.decision == DECISION_BLOCK
    assert sens_res.reason_code == "SENSITIVE_TABLE_DENIED"


# ---------------------------------------------------------------------------
# 2. UPDATE and DELETE Without WHERE Always BLOCK
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "params"),
    [
        ("UPDATE orders SET order_status = ?", ["cancelled"]),
        ("DELETE FROM orders", None),
        (
            "WITH recent AS (SELECT id FROM orders WHERE id = ?) DELETE FROM orders",
            [1],
        ),
        (
            "WITH recent AS (SELECT id FROM orders WHERE id = ?) UPDATE orders SET order_status = ?",
            [1, "archived"],
        ),
    ],
)
def test_update_and_delete_without_where_is_always_blocked(
    db_session: Session, sql: str, params: Any
) -> None:
    """Even with an explicit ALLOW policy, UPDATE and DELETE without WHERE are unconditionally BLOCK."""
    target_db = _create_db_conn(db_session)
    agent = _create_agent(
        db_session,
        name="broad-writer",
        database_connection_id=target_db.id,
        access_mode="read_write",
        allowed_tables=["orders"],
    )
    permissive_policy = Policy(
        id=1,
        name="permissive-orders-write",
        effect="ALLOW",
        priority=9999,
        allowed_operations=["SELECT", "UPDATE", "DELETE"],
        target_tables=["orders"],
        conditions={},
        is_active=True,
    )

    val_res = validate_sql(sql, params=params)
    assert val_res.valid is True
    assert val_res.has_where_clause is False
    assert val_res.estimated_scope == "all rows"

    decision = evaluate_policy(
        agent=agent,
        validation_result=val_res,
        target_database=target_db,
        policies=[permissive_policy],
        params=params,
    )
    assert decision.decision == DECISION_BLOCK
    assert decision.reason_code == "UNBOUNDED_WRITE_BLOCKED"
    assert sql not in decision.reason


# ---------------------------------------------------------------------------
# 3. Policy Priority & Conflict Resolution (BLOCK > REQUIRE_APPROVAL > ALLOW)
# ---------------------------------------------------------------------------


def test_policy_conflict_resolution_and_priority_ordering(db_session: Session) -> None:
    """Verify BLOCK beats REQUIRE_APPROVAL beats ALLOW, and higher priority wins within the same effect."""
    target_db = _create_db_conn(db_session)
    agent = _create_agent(
        db_session,
        name="conflict-test-agent",
        database_connection_id=target_db.id,
        access_mode="read_write",
        allowed_tables=["orders", "shipments"],
    )

    low_allow = Policy(
        id=1,
        name="allow-low-priority",
        effect="ALLOW",
        priority=50,
        allowed_operations=["UPDATE"],
        target_tables=["orders"],
        conditions={},
        is_active=True,
    )
    high_allow = Policy(
        id=2,
        name="allow-high-priority",
        effect="ALLOW",
        priority=500,
        allowed_operations=["UPDATE"],
        target_tables=["orders"],
        conditions={},
        is_active=True,
    )
    low_approval = Policy(
        id=3,
        name="approval-low-priority",
        effect="REQUIRE_APPROVAL",
        priority=10,
        allowed_operations=["UPDATE"],
        target_tables=["orders"],
        conditions={},
        is_active=True,
    )
    high_approval = Policy(
        id=4,
        name="approval-high-priority",
        effect="REQUIRE_APPROVAL",
        priority=200,
        allowed_operations=["UPDATE"],
        target_tables=["orders"],
        conditions={},
        is_active=True,
    )
    lowest_prio_block = Policy(
        id=5,
        name="block-lowest-priority",
        effect="BLOCK",
        priority=1,
        allowed_operations=["UPDATE"],
        target_tables=["orders"],
        conditions={},
        is_active=True,
    )
    higher_prio_block = Policy(
        id=6,
        name="block-higher-priority",
        effect="BLOCK",
        priority=75,
        allowed_operations=["UPDATE"],
        target_tables=["orders"],
        conditions={},
        is_active=True,
    )
    inactive_block = Policy(
        id=7,
        name="inactive-block",
        effect="BLOCK",
        priority=9999,
        allowed_operations=["UPDATE"],
        target_tables=["orders"],
        conditions={},
        is_active=False,
    )

    val_res = validate_sql(
        "UPDATE orders SET order_status = ? WHERE id = ?",
        params=["shipped", 12],
    )

    # 1. Within ALLOW, higher priority (500) beats lower priority (50); inactive BLOCK ignored
    res_allow = evaluate_policy(
        agent=agent,
        validation_result=val_res,
        target_database=target_db,
        policies=[low_allow, high_allow, inactive_block],
    )
    assert res_allow.decision == DECISION_ALLOW
    assert res_allow.triggered_policy == high_allow

    # 2. REQUIRE_APPROVAL (even priority 10) beats ALLOW (priority 500); higher approval (200) wins
    res_approval = evaluate_policy(
        agent=agent,
        validation_result=val_res,
        target_database=target_db,
        policies=[high_allow, low_approval, high_approval],
    )
    assert res_approval.decision == DECISION_REQUIRE_APPROVAL
    assert res_approval.triggered_policy == high_approval

    # 3. BLOCK (even priority 1) beats REQUIRE_APPROVAL (200) and ALLOW (500); higher BLOCK (75) wins
    res_block = evaluate_policy(
        agent=agent,
        validation_result=val_res,
        target_database=target_db,
        policies=[high_allow, high_approval, lowest_prio_block, higher_prio_block],
    )
    assert res_block.decision == DECISION_BLOCK
    assert res_block.triggered_policy == higher_prio_block

    # 4. Multi-table JOIN where only `orders` has an ALLOW policy (`shipments` uncovered) -> BLOCK
    join_val = validate_sql(
        "SELECT o.id, s.tracking_number FROM orders o JOIN shipments s ON s.order_id = o.id WHERE o.id = ?",
        params=[12],
    )
    orders_only_select = Policy(
        id=8,
        name="allow-orders-select-only",
        effect="ALLOW",
        priority=100,
        allowed_operations=["SELECT"],
        target_tables=["orders"],
        conditions={},
        is_active=True,
    )
    res_partial = evaluate_policy(
        agent=agent,
        validation_result=join_val,
        target_database=target_db,
        policies=[orders_only_select],
    )
    assert res_partial.decision == DECISION_BLOCK
    assert res_partial.reason_code == "DEFAULT_DENY_NO_POLICY"


# ---------------------------------------------------------------------------
# 4. Transparent Rule-Based Risk Engine (All Rules, Boundaries & Non-ML Check)
# ---------------------------------------------------------------------------


def test_risk_engine_is_transparent_non_ml_and_excludes_unusual_hour() -> None:
    """Verify risk_engine has no unusual-hour rule, no ML imports, and policy_engine does not depend on it."""
    risk_src = inspect.getsource(risk_engine)
    policy_src = inspect.getsource(policy_engine)

    assert "UNUSUAL_HOUR" not in RISK_RULE_POINTS
    for key in RISK_RULE_POINTS:
        assert "hour" not in key.lower()
        assert "time" not in key.lower()

    assert "sklearn" not in risk_src
    assert "torch" not in risk_src
    assert "risk_engine" not in policy_src
    assert "assess_risk" not in policy_src


@pytest.mark.parametrize(
    ("score", "expected_category"),
    [
        (0, RISK_CATEGORY_LOW),
        (1, RISK_CATEGORY_LOW),
        (24, RISK_CATEGORY_LOW),
        (25, RISK_CATEGORY_MEDIUM),
        (49, RISK_CATEGORY_MEDIUM),
        (50, RISK_CATEGORY_HIGH),
        (74, RISK_CATEGORY_HIGH),
        (75, RISK_CATEGORY_CRITICAL),
        (99, RISK_CATEGORY_CRITICAL),
        (100, RISK_CATEGORY_CRITICAL),
        (150, RISK_CATEGORY_CRITICAL),
    ],
)
def test_risk_category_exact_boundaries(score: int, expected_category: str) -> None:
    """Test every category boundary across LOW (0-24), MEDIUM (25-49), HIGH (50-74), and CRITICAL (75-100)."""
    assert classify_risk_category(score) == expected_category


@pytest.mark.parametrize(
    ("sql", "params", "expected_score", "expected_category", "expected_rule_names"),
    [
        # Filtered SELECT on 1 non-sensitive table -> 0 (LOW)
        (
            "SELECT id, order_status FROM orders WHERE id = ?",
            [1],
            0,
            RISK_CATEGORY_LOW,
            [],
        ),
        # Filtered SELECT joining 3 non-sensitive tables -> MANY_TABLES_JOINED (+15, LOW)
        (
            """
            SELECT o.id, oi.quantity, s.tracking_number
            FROM orders o
            JOIN order_items oi ON oi.order_id = o.id
            JOIN shipments s ON s.order_id = o.id
            WHERE o.id = ?
            """,
            [1],
            15,
            RISK_CATEGORY_LOW,
            ["MANY_TABLES_JOINED"],
        ),
        # Limited SELECT without WHERE -> NO_WHERE_CLAUSE (+20, LOW)
        (
            "SELECT id, name FROM products LIMIT 10",
            None,
            20,
            RISK_CATEGORY_LOW,
            ["NO_WHERE_CLAUSE"],
        ),
        # Filtered UPDATE on non-sensitive table -> WRITE_OPERATION (+25, MEDIUM boundary)
        (
            "UPDATE inventory SET quantity_on_hand = ? WHERE product_id = ?",
            [50, 2],
            25,
            RISK_CATEGORY_MEDIUM,
            ["WRITE_OPERATION"],
        ),
        # Filtered SELECT on sensitive table -> SENSITIVE_TABLE_TOUCHED (+30, MEDIUM)
        (
            "SELECT id, full_name FROM customers WHERE id = ?",
            [1],
            30,
            RISK_CATEGORY_MEDIUM,
            ["SENSITIVE_TABLE_TOUCHED"],
        ),
        # Unfiltered SELECT all rows on non-sensitive table -> NO_WHERE_CLAUSE (+20) + LARGE_SCOPE (+20) = 40 (MEDIUM)
        (
            "SELECT id, order_status FROM orders",
            None,
            40,
            RISK_CATEGORY_MEDIUM,
            ["NO_WHERE_CLAUSE", "LARGE_SCOPE"],
        ),
        # Filtered DELETE on non-sensitive table -> WRITE_OPERATION (+25) + DESTRUCTIVE_DELETE (+15) = 40 (MEDIUM)
        (
            "DELETE FROM refunds WHERE id = ?",
            [4],
            40,
            RISK_CATEGORY_MEDIUM,
            ["WRITE_OPERATION", "DESTRUCTIVE_DELETE"],
        ),
        # Limited SELECT without WHERE on sensitive table -> SENSITIVE (+30) + NO_WHERE (+20) = 50 (HIGH boundary)
        (
            "SELECT id, email FROM customers LIMIT 5",
            None,
            50,
            RISK_CATEGORY_HIGH,
            ["SENSITIVE_TABLE_TOUCHED", "NO_WHERE_CLAUSE"],
        ),
        # Filtered UPDATE on sensitive table -> SENSITIVE (+30) + WRITE (+25) = 55 (HIGH)
        (
            "UPDATE drivers SET status = ? WHERE id = ?",
            ["available", 3],
            55,
            RISK_CATEGORY_HIGH,
            ["SENSITIVE_TABLE_TOUCHED", "WRITE_OPERATION"],
        ),
        # Unbounded UPDATE without WHERE -> WRITE (25) + NO_WHERE (20) + LARGE_SCOPE (20) + UNBOUNDED_WRITE (15) = 80 (CRITICAL)
        (
            "UPDATE orders SET order_status = ?",
            ["cancelled"],
            80,
            RISK_CATEGORY_CRITICAL,
            ["WRITE_OPERATION", "NO_WHERE_CLAUSE", "LARGE_SCOPE", "UNBOUNDED_WRITE"],
        ),
        # Unbounded DELETE on sensitive table -> clamped to 100 (CRITICAL)
        (
            "DELETE FROM customers",
            None,
            100,
            RISK_CATEGORY_CRITICAL,
            [
                "SENSITIVE_TABLE_TOUCHED",
                "WRITE_OPERATION",
                "DESTRUCTIVE_DELETE",
                "NO_WHERE_CLAUSE",
                "LARGE_SCOPE",
                "UNBOUNDED_WRITE",
            ],
        ),
    ],
)
def test_each_risk_rule_score_category_and_explanation(
    sql: str,
    params: Any,
    expected_score: int,
    expected_category: str,
    expected_rule_names: List[str],
) -> None:
    """Verify every risk rule, score clamping, triggered rule points, and plain-language explanation."""
    val_res = validate_sql(sql, params=params)
    assert val_res.valid is True

    risk = assess_risk(val_res)
    assert risk.score == expected_score
    assert risk.category == expected_category
    assert [r.name for r in risk.triggered_rules] == expected_rule_names
    for rule in risk.triggered_rules:
        assert rule.points == RISK_RULE_POINTS[rule.name]
    assert f"{expected_score}/100" in risk.explanation
    assert expected_category in risk.explanation
    assert sql not in risk.explanation


# ---------------------------------------------------------------------------
# 5. Three Example Agents End-to-End (Seed Script, Not App Startup)
# ---------------------------------------------------------------------------


def test_policies_not_seeded_on_startup_and_three_example_agents_end_to_end(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify startup leaves policies empty, seed script is idempotent, and all 3 example agents enforce spec."""
    _, admin_token = _create_user_with_token(db_session, username="phase5_admin", role="admin")
    headers = {"Authorization": f"Bearer {admin_token}"}

    # 1. App startup must NOT auto-seed policies
    initial_resp = client.get("/api/policies", headers=headers)
    assert initial_resp.status_code == 200
    assert initial_resp.json()["total"] == 0

    # 2. Seed with configurable REFUND_APPROVAL_THRESHOLD=125.0 and verify idempotent re-run
    monkeypatch.setenv("REFUND_APPROVAL_THRESHOLD", "125.0")
    get_settings.cache_clear()

    first_seed = seed_example_agents_and_policies(db_session)
    assert set(first_seed.agents_by_name.keys()) == {
        "support-agent",
        "refund-agent",
        "inventory-agent",
    }
    assert len(first_seed.newly_issued_api_keys) == 3
    assert first_seed.refund_approval_threshold == 125.0

    # Re-running does NOT duplicate rows or overwrite existing agent API keys
    second_seed = seed_example_agents_and_policies(db_session)
    assert second_seed.newly_issued_api_keys == {}
    assert client.get("/api/policies", headers=headers).json()["total"] == len(
        first_seed.policies_by_name
    )

    target_db = db_session.execute(
        select(DatabaseConnection).where(
            DatabaseConnection.id == first_seed.database_connection_id
        )
    ).scalar_one()

    support_agent = second_seed.agents_by_name["support-agent"]
    refund_agent = second_seed.agents_by_name["refund-agent"]
    inventory_agent = second_seed.agents_by_name["inventory-agent"]

    def _run_check(agent_obj: Agent, sql_str: str, query_params: Any = None) -> Tuple[str, int]:
        v = validate_sql(sql_str, params=query_params)
        p = evaluate_agent_query_policy(
            db_session,
            agent=agent_obj,
            validation_result=v,
            target_database=target_db,
            params=query_params,
        )
        r = assess_risk(v, extra_sensitive_tables=target_db.sensitive_tables)
        return p.decision, r.score

    # --- support-agent ---
    assert (
        _run_check(
            support_agent,
            "SELECT o.id, o.order_status, s.tracking_number FROM orders o JOIN shipments s ON s.order_id = o.id WHERE o.id = ?",
            [10],
        )[0]
        == DECISION_ALLOW
    )
    # support-agent reading customers / payments / drivers MUST be BLOCK
    assert (
        _run_check(support_agent, "SELECT id, full_name, email FROM customers WHERE id = ?", [1])[0]
        == DECISION_BLOCK
    )
    assert (
        _run_check(support_agent, "SELECT id, amount FROM payments WHERE order_id = ?", [1])[0]
        == DECISION_BLOCK
    )
    assert (
        _run_check(support_agent, "SELECT id, phone FROM drivers WHERE id = ?", [1])[0]
        == DECISION_BLOCK
    )
    assert (
        _run_check(
            support_agent,
            "SELECT o.id, c.email FROM orders o JOIN customers c ON c.id = o.customer_id WHERE o.id = ?",
            [1],
        )[0]
        == DECISION_BLOCK
    )
    # support-agent attempting UPDATE on orders -> BLOCK
    assert (
        _run_check(
            support_agent,
            "UPDATE orders SET order_status = ? WHERE id = ?",
            ["shipped", 1],
        )[0]
        == DECISION_BLOCK
    )

    # --- refund-agent (threshold = 125.0) ---
    # Below and equal to threshold -> ALLOW (note identical risk score 25 for both below & above!)
    dec_low, risk_low = _run_check(
        refund_agent,
        "UPDATE refunds SET refund_status = ?, amount = ? WHERE id = ?",
        ["processed", 80.0, 5],
    )
    assert dec_low == DECISION_ALLOW
    assert risk_low == 25

    dec_exact, _ = _run_check(
        refund_agent,
        "UPDATE refunds SET amount = ? WHERE id = ?",
        [125.0, 5],
    )
    assert dec_exact == DECISION_ALLOW

    # Above threshold (positional & named params, plus dynamic expression) -> REQUIRE_APPROVAL
    dec_high_pos, risk_high_pos = _run_check(
        refund_agent,
        "UPDATE refunds SET refund_status = ?, amount = ? WHERE id = ?",
        ["processed", 125.01, 5],
    )
    assert dec_high_pos == DECISION_REQUIRE_APPROVAL
    assert risk_high_pos == 25  # Proves decision does NOT depend solely on risk score!

    dec_high_named, _ = _run_check(
        refund_agent,
        "UPDATE refunds SET amount = :new_amt WHERE id = :rid",
        {"new_amt": 450.0, "rid": 5},
    )
    assert dec_high_named == DECISION_REQUIRE_APPROVAL

    dec_computed, _ = _run_check(
        refund_agent,
        "UPDATE refunds SET amount = amount + ? WHERE id = ?",
        [10.0, 5],
    )
    assert dec_computed == DECISION_REQUIRE_APPROVAL

    # refund-agent DELETE and missing-WHERE UPDATE -> BLOCK
    assert (
        _run_check(refund_agent, "DELETE FROM refunds WHERE id = ?", [5])[0]
        == DECISION_BLOCK
    )
    assert (
        _run_check(refund_agent, "UPDATE refunds SET refund_status = ?", ["processed"])[0]
        == DECISION_BLOCK
    )

    # --- inventory-agent ---
    assert (
        _run_check(
            inventory_agent,
            "SELECT i.quantity_on_hand, p.sku FROM inventory i JOIN products p ON p.id = i.product_id WHERE p.id = ?",
            [3],
        )[0]
        == DECISION_ALLOW
    )
    assert (
        _run_check(
            inventory_agent,
            "UPDATE inventory SET quantity_on_hand = ? WHERE product_id = ?",
            [120, 3],
        )[0]
        == DECISION_ALLOW
    )
    assert (
        _run_check(inventory_agent, "DELETE FROM inventory WHERE product_id = ?", [3])[0]
        == DECISION_BLOCK
    )
    assert (
        _run_check(inventory_agent, "UPDATE inventory SET quantity_on_hand = ?", [0])[0]
        == DECISION_BLOCK
    )


# ---------------------------------------------------------------------------
# 6. /api/policies Admin CRUD, Auth Guards, Non-Admin 403 & Validation
# ---------------------------------------------------------------------------


def test_policies_routes_auth_non_admin_rejected_crud_pagination_and_validation(
    client: TestClient,
    db_session: Session,
) -> None:
    """Verify /api/policies requires valid admin JWT, rejects auditor (403), validates payloads, and performs CRUD."""
    # 1. Unauthenticated requests rejected with 401
    assert client.get("/api/policies").status_code == 401
    assert client.post("/api/policies", json={}).status_code == 401
    assert client.put("/api/policies/1", json={}).status_code == 401
    assert client.delete("/api/policies/1").status_code == 401

    # 2. Non-admin (`auditor`) role rejected with 403 on all /api/policies endpoints
    _, auditor_token = _create_user_with_token(
        db_session, username="phase5_auditor", role="auditor"
    )
    auditor_headers = {"Authorization": f"Bearer {auditor_token}"}
    assert client.get("/api/policies", headers=auditor_headers).status_code == 403
    assert (
        client.post(
            "/api/policies",
            headers=auditor_headers,
            json={
                "name": "unauth-policy",
                "effect": "ALLOW",
                "priority": 100,
                "allowed_operations": ["SELECT"],
                "target_tables": ["orders"],
            },
        ).status_code
        == 403
    )
    assert (
        client.put(
            "/api/policies/1",
            headers=auditor_headers,
            json={"priority": 200},
        ).status_code
        == 403
    )
    assert client.delete("/api/policies/1", headers=auditor_headers).status_code == 403

    # 3. Admin CRUD lifecycle + pagination + filtering
    _, admin_token = _create_user_with_token(
        db_session, username="phase5_crud_admin", role="admin"
    )
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    target_db = _create_db_conn(db_session, name="crud-target-db")
    agent = _create_agent(
        db_session,
        name="crud-agent",
        database_connection_id=target_db.id,
        allowed_tables=["refunds"],
    )

    create_resp = client.post(
        "/api/policies",
        headers=admin_headers,
        json={
            "name": "refund-threshold-gate",
            "description": "Require approval when refund amount > 150",
            "agent_id": agent.id,
            "database_connection_id": target_db.id,
            "effect": "require_approval",
            "priority": 350,
            "allowed_operations": ["update"],
            "target_tables": ["REFUNDS"],
            "conditions": {"column": "amount", "operator": "gt", "value": 150},
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    policy_id = created["id"]
    assert created["effect"] == "REQUIRE_APPROVAL"
    assert created["allowed_operations"] == ["UPDATE"]
    assert created["target_tables"] == ["refunds"]
    assert created["conditions"] == {"column": "amount", "operator": "gt", "value": 150.0}

    # Duplicate policy name -> 409 Conflict
    dup_resp = client.post(
        "/api/policies",
        headers=admin_headers,
        json={
            "name": "refund-threshold-gate",
            "effect": "BLOCK",
            "priority": 400,
            "allowed_operations": ["DELETE"],
            "target_tables": ["refunds"],
        },
    )
    assert dup_resp.status_code == 409

    # Create a second policy to verify pagination and priority ordering
    second_resp = client.post(
        "/api/policies",
        headers=admin_headers,
        json={
            "name": "refund-delete-block",
            "agent_id": agent.id,
            "database_connection_id": target_db.id,
            "effect": "BLOCK",
            "priority": 800,
            "allowed_operations": ["DELETE"],
            "target_tables": ["refunds"],
        },
    )
    assert second_resp.status_code == 201

    page_one = client.get("/api/policies?skip=0&limit=1", headers=admin_headers)
    assert page_one.status_code == 200
    p1_data = page_one.json()
    assert p1_data["total"] == 2
    assert len(p1_data["items"]) == 1
    assert p1_data["items"][0]["name"] == "refund-delete-block"  # priority 800 > 350

    filtered = client.get(
        "/api/policies?effect=REQUIRE_APPROVAL",
        headers=admin_headers,
    )
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1
    assert filtered.json()["items"][0]["id"] == policy_id

    # PUT update threshold and priority
    upd_resp = client.put(
        f"/api/policies/{policy_id}",
        headers=admin_headers,
        json={
            "priority": 420,
            "conditions": {"column": "amount", "operator": "gt", "value": 200.0},
        },
    )
    assert upd_resp.status_code == 200
    assert upd_resp.json()["priority"] == 420
    assert upd_resp.json()["conditions"]["value"] == 200.0

    # DELETE policy
    del_resp = client.delete(f"/api/policies/{policy_id}", headers=admin_headers)
    assert del_resp.status_code == 200
    assert client.delete(f"/api/policies/{policy_id}", headers=admin_headers).status_code == 404

    # Audit log check (CREATED, UPDATED, DELETED recorded without stack traces)
    events = (
        db_session.execute(select(AuditLog.event_type).order_by(AuditLog.id.asc()))
        .scalars()
        .all()
    )
    assert "POLICY_CREATED" in events
    assert "POLICY_UPDATED" in events
    assert "POLICY_DELETED" in events

    # 4. Input validation errors return clean 422 / 404 without stack traces
    invalid_payloads = [
        # Invalid effect
        {
            "name": "bad-effect",
            "effect": "PERMIT",
            "priority": 100,
            "allowed_operations": ["SELECT"],
            "target_tables": ["orders"],
        },
        # Out-of-range priority
        {
            "name": "bad-priority",
            "effect": "ALLOW",
            "priority": 0,
            "allowed_operations": ["SELECT"],
            "target_tables": ["orders"],
        },
        # Disallowed DDL operation
        {
            "name": "bad-op",
            "effect": "ALLOW",
            "priority": 100,
            "allowed_operations": ["DROP"],
            "target_tables": ["orders"],
        },
        # Internal SQLite table
        {
            "name": "bad-table",
            "effect": "ALLOW",
            "priority": 100,
            "allowed_operations": ["SELECT"],
            "target_tables": ["sqlite_master"],
        },
        # Typo / unknown key in conditions
        {
            "name": "bad-cond-key",
            "effect": "REQUIRE_APPROVAL",
            "priority": 100,
            "allowed_operations": ["UPDATE"],
            "target_tables": ["refunds"],
            "conditions": {"colmun": "amount", "operator": "gt", "value": 100},
        },
        # Incomplete threshold triplet
        {
            "name": "incomplete-triplet",
            "effect": "REQUIRE_APPROVAL",
            "priority": 100,
            "allowed_operations": ["UPDATE"],
            "target_tables": ["refunds"],
            "conditions": {"column": "amount", "operator": "gt"},
        },
        # Negative max_amount
        {
            "name": "negative-threshold",
            "effect": "REQUIRE_APPROVAL",
            "priority": 100,
            "allowed_operations": ["UPDATE"],
            "target_tables": ["refunds"],
            "conditions": {"max_amount": -10},
        },
    ]
    for bad_body in invalid_payloads:
        bad_resp = client.post("/api/policies", headers=admin_headers, json=bad_body)
        assert bad_resp.status_code == 422
        assert "Traceback" not in bad_resp.text

    # Nonexistent agent_id -> 404
    missing_fk_resp = client.post(
        "/api/policies",
        headers=admin_headers,
        json={
            "name": "missing-agent-fk",
            "agent_id": 999999,
            "effect": "ALLOW",
            "priority": 100,
            "allowed_operations": ["SELECT"],
            "target_tables": ["orders"],
        },
    )
    assert missing_fk_resp.status_code == 404
