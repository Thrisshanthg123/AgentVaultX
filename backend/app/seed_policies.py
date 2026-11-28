"""Standalone idempotent seed script for example agents and default-deny policies.

Usage (from `backend/` directory):
    python -m app.seed_policies

Or from repository root:
    python demo/seed_policies.py

Security & design guarantees:
- Executed ONLY as an explicit standalone script — NEVER run automatically during FastAPI
  application startup.
- Reads `DATABASE_URL`, `DEMO_DATABASE_URL`, `ENCRYPTION_KEY`, and
  `REFUND_APPROVAL_THRESHOLD` strictly from environment variables / `.env`.
- Generates fresh cryptographically random API keys only on initial agent creation and
  stores strictly Argon2id hashes (`api_key_hash`) in `agentvaultx_meta.db`.
- Seeds the three reference agents and their fine-grained policies:
  1. `support-agent`: read-only (`SELECT`) on `orders` and `shipments`; explicit `BLOCK`
     and `denied_tables` on `customers`, `payments`, and `drivers`.
  2. `refund-agent`: can `SELECT` `refunds`/`orders` and `UPDATE` `refunds` (with `WHERE`);
     `UPDATE` amounts above configurable `REFUND_APPROVAL_THRESHOLD` trigger
     `REQUIRE_APPROVAL`; `DELETE` is `BLOCK`.
  3. `inventory-agent`: can `SELECT` `inventory`/`products` and `UPDATE` `inventory`
     (with `WHERE`); `DELETE` is `BLOCK`.
"""

from dataclasses import dataclass
import secrets
import sys
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import Base, get_meta_engine, get_session_factory
from app.domain_config import SENSITIVE_TABLES
from app.models import Agent, AuditLog, DatabaseConnection, Policy
from app.security.encryption import encrypt_connection_url
from app.security.passwords import hash_password
from app.utils.db_adapter import detect_database_type

DEMO_CONNECTION_NAME = "delivery-demo"


@dataclass(frozen=True)
class SeedPoliciesSummary:
    """Summary returned after idempotently seeding demo connection, agents, and policies."""

    database_connection_id: int
    agents_by_name: Dict[str, Agent]
    policies_by_name: Dict[str, Policy]
    newly_issued_api_keys: Dict[str, str]
    refund_approval_threshold: float


def _generate_agent_api_key() -> tuple[str, str, str]:
    """Return `(raw_key, key_prefix, argon2_hash)` using CSPRNG entropy."""
    raw_key = f"avx_{secrets.token_urlsafe(32)}"
    prefix = raw_key[:16]
    hashed = hash_password(raw_key)
    return raw_key, prefix, hashed


def ensure_demo_database_connection(
    db: Session,
    *,
    connection_name: str = DEMO_CONNECTION_NAME,
    demo_database_url: Optional[str] = None,
) -> DatabaseConnection:
    """Ensure a `DatabaseConnection` entry exists for the protected demo delivery DB."""
    existing = db.execute(
        select(DatabaseConnection).where(DatabaseConnection.name == connection_name)
    ).scalar_one_or_none()

    settings = get_settings()
    resolved_url = (demo_database_url or settings.DEMO_DATABASE_URL).strip()
    db_type = detect_database_type(resolved_url)
    encrypted_url = encrypt_connection_url(resolved_url)
    canonical_sensitive = sorted(SENSITIVE_TABLES)

    if existing is not None:
        existing.database_type = db_type
        existing.encrypted_connection_url = encrypted_url
        existing.sensitive_tables = canonical_sensitive
        existing.is_active = True
        db.flush()
        return existing

    created = DatabaseConnection(
        name=connection_name,
        description="Protected Amazon-style online delivery demo database",
        database_type=db_type,
        encrypted_connection_url=encrypted_url,
        sensitive_tables=canonical_sensitive,
        is_active=True,
    )
    db.add(created)
    db.flush()
    return created


def _upsert_agent(
    db: Session,
    *,
    name: str,
    description: str,
    access_mode: str,
    allowed_tables: List[str],
    denied_tables: List[str],
    database_connection_id: int,
    newly_issued_keys: Dict[str, str],
) -> Agent:
    existing = db.execute(select(Agent).where(Agent.name == name)).scalar_one_or_none()
    if existing is not None:
        existing.description = description
        existing.access_mode = access_mode
        existing.allowed_tables = list(allowed_tables)
        existing.denied_tables = list(denied_tables)
        existing.database_connection_id = database_connection_id
        existing.is_active = True
        existing.revoked_at = None
        db.flush()
        return existing

    raw_key, key_prefix, key_hash = _generate_agent_api_key()
    agent = Agent(
        name=name,
        description=description,
        api_key_prefix=key_prefix,
        api_key_hash=key_hash,
        access_mode=access_mode,
        allowed_tables=list(allowed_tables),
        denied_tables=list(denied_tables),
        database_connection_id=database_connection_id,
        is_active=True,
        revoked_at=None,
    )
    db.add(agent)
    db.flush()
    newly_issued_keys[name] = raw_key
    return agent


def _upsert_policy(
    db: Session,
    *,
    name: str,
    description: str,
    agent_id: int,
    database_connection_id: int,
    effect: str,
    priority: int,
    allowed_operations: List[str],
    target_tables: List[str],
    conditions: Dict[str, Any],
) -> Policy:
    existing = db.execute(select(Policy).where(Policy.name == name)).scalar_one_or_none()
    if existing is not None:
        existing.description = description
        existing.agent_id = agent_id
        existing.database_connection_id = database_connection_id
        existing.effect = effect
        existing.priority = priority
        existing.allowed_operations = list(allowed_operations)
        existing.target_tables = list(target_tables)
        existing.conditions = dict(conditions)
        existing.is_active = True
        db.flush()
        return existing

    policy = Policy(
        name=name,
        description=description,
        agent_id=agent_id,
        database_connection_id=database_connection_id,
        effect=effect,
        priority=priority,
        allowed_operations=list(allowed_operations),
        target_tables=list(target_tables),
        conditions=dict(conditions),
        is_active=True,
    )
    db.add(policy)
    db.flush()
    return policy


def seed_example_agents_and_policies(
    db: Session,
    *,
    database_connection: Optional[DatabaseConnection] = None,
    refund_approval_threshold: Optional[float] = None,
) -> SeedPoliciesSummary:
    """Idempotently seed `support-agent`, `refund-agent`, and `inventory-agent` plus policies."""
    settings = get_settings()
    threshold = (
        float(refund_approval_threshold)
        if refund_approval_threshold is not None
        else float(settings.REFUND_APPROVAL_THRESHOLD)
    )
    if threshold <= 0:
        raise ValueError("refund_approval_threshold must be greater than zero.")

    db_conn = database_connection or ensure_demo_database_connection(db)
    newly_issued_keys: Dict[str, str] = {}

    # 1. support-agent: read-only on orders & shipments; zero access to customers/payments/drivers
    support_agent = _upsert_agent(
        db,
        name="support-agent",
        description="Customer support lookup agent restricted to read-only order and shipment status.",
        access_mode="read_only",
        allowed_tables=["orders", "shipments"],
        denied_tables=sorted(SENSITIVE_TABLES),
        database_connection_id=db_conn.id,
        newly_issued_keys=newly_issued_keys,
    )

    # 2. refund-agent: can UPDATE refunds (approval required above threshold); no DELETE
    refund_agent = _upsert_agent(
        db,
        name="refund-agent",
        description="Refund processing agent permitted to update refunds with threshold-based approval.",
        access_mode="read_write",
        allowed_tables=["refunds", "orders"],
        denied_tables=sorted(SENSITIVE_TABLES),
        database_connection_id=db_conn.id,
        newly_issued_keys=newly_issued_keys,
    )

    # 3. inventory-agent: can UPDATE inventory; DELETE is BLOCK
    inventory_agent = _upsert_agent(
        db,
        name="inventory-agent",
        description="Warehouse stock agent permitted to read catalog/inventory and update stock counts.",
        access_mode="read_write",
        allowed_tables=["inventory", "products"],
        denied_tables=sorted(SENSITIVE_TABLES),
        database_connection_id=db_conn.id,
        newly_issued_keys=newly_issued_keys,
    )

    seeded_policies: List[Policy] = [
        # support-agent policies
        _upsert_policy(
            db,
            name="support-agent-allow-orders-shipments-read",
            description="Allow support-agent SELECT queries on orders and shipments.",
            agent_id=support_agent.id,
            database_connection_id=db_conn.id,
            effect="ALLOW",
            priority=100,
            allowed_operations=["SELECT"],
            target_tables=["orders", "shipments"],
            conditions={},
        ),
        _upsert_policy(
            db,
            name="support-agent-block-sensitive-tables",
            description="Explicitly block support-agent from customers, payments, and drivers.",
            agent_id=support_agent.id,
            database_connection_id=db_conn.id,
            effect="BLOCK",
            priority=900,
            allowed_operations=["SELECT", "INSERT", "UPDATE", "DELETE"],
            target_tables=sorted(SENSITIVE_TABLES),
            conditions={},
        ),
        # refund-agent policies
        _upsert_policy(
            db,
            name="refund-agent-allow-refunds-orders-read",
            description="Allow refund-agent SELECT queries on refunds and orders.",
            agent_id=refund_agent.id,
            database_connection_id=db_conn.id,
            effect="ALLOW",
            priority=100,
            allowed_operations=["SELECT"],
            target_tables=["refunds", "orders"],
            conditions={},
        ),
        _upsert_policy(
            db,
            name="refund-agent-allow-update-refunds",
            description="Allow refund-agent filtered UPDATE statements on refunds.",
            agent_id=refund_agent.id,
            database_connection_id=db_conn.id,
            effect="ALLOW",
            priority=100,
            allowed_operations=["UPDATE"],
            target_tables=["refunds"],
            conditions={"require_where": True},
        ),
        _upsert_policy(
            db,
            name="refund-agent-require-approval-above-threshold",
            description=f"Require admin approval when refund-agent updates refund amount > {threshold:g}.",
            agent_id=refund_agent.id,
            database_connection_id=db_conn.id,
            effect="REQUIRE_APPROVAL",
            priority=300,
            allowed_operations=["UPDATE"],
            target_tables=["refunds"],
            conditions={"column": "amount", "operator": "gt", "value": threshold},
        ),
        _upsert_policy(
            db,
            name="refund-agent-block-delete",
            description="Block all DELETE operations by refund-agent.",
            agent_id=refund_agent.id,
            database_connection_id=db_conn.id,
            effect="BLOCK",
            priority=900,
            allowed_operations=["DELETE"],
            target_tables=["refunds", "orders"],
            conditions={},
        ),
        # inventory-agent policies
        _upsert_policy(
            db,
            name="inventory-agent-allow-inventory-products-read",
            description="Allow inventory-agent SELECT queries on inventory and products.",
            agent_id=inventory_agent.id,
            database_connection_id=db_conn.id,
            effect="ALLOW",
            priority=100,
            allowed_operations=["SELECT"],
            target_tables=["inventory", "products"],
            conditions={},
        ),
        _upsert_policy(
            db,
            name="inventory-agent-allow-update-inventory",
            description="Allow inventory-agent filtered UPDATE statements on inventory.",
            agent_id=inventory_agent.id,
            database_connection_id=db_conn.id,
            effect="ALLOW",
            priority=100,
            allowed_operations=["UPDATE"],
            target_tables=["inventory"],
            conditions={"require_where": True},
        ),
        _upsert_policy(
            db,
            name="inventory-agent-block-delete",
            description="Block all DELETE operations by inventory-agent.",
            agent_id=inventory_agent.id,
            database_connection_id=db_conn.id,
            effect="BLOCK",
            priority=900,
            allowed_operations=["DELETE"],
            target_tables=["inventory", "products"],
            conditions={},
        ),
    ]

    db.add(
        AuditLog(
            event_type="EXAMPLE_POLICIES_SEEDED",
            actor_type="system",
            database_connection_id=db_conn.id,
            reason="Seeded reference agents (support-agent, refund-agent, inventory-agent) and policies",
            details={
                "agents": [support_agent.name, refund_agent.name, inventory_agent.name],
                "policy_count": len(seeded_policies),
                "refund_approval_threshold": threshold,
            },
        )
    )
    db.commit()

    for ag in (support_agent, refund_agent, inventory_agent):
        db.refresh(ag)
    for pol in seeded_policies:
        db.refresh(pol)

    return SeedPoliciesSummary(
        database_connection_id=db_conn.id,
        agents_by_name={
            support_agent.name: support_agent,
            refund_agent.name: refund_agent,
            inventory_agent.name: inventory_agent,
        },
        policies_by_name={pol.name: pol for pol in seeded_policies},
        newly_issued_api_keys=newly_issued_keys,
        refund_approval_threshold=threshold,
    )


def main() -> int:
    """CLI entrypoint for seeding example agents and policies into the metadata database."""
    try:
        engine = get_meta_engine()
        Base.metadata.create_all(bind=engine)
        session_factory = get_session_factory()
        with session_factory() as db:
            summary = seed_example_agents_and_policies(db)
    except Exception as exc:
        print(f"Error seeding example policies: {type(exc).__name__}", file=sys.stderr)
        return 1

    print(
        f"Seeded {len(summary.agents_by_name)} agents and {len(summary.policies_by_name)} policies "
        f"(refund approval threshold > {summary.refund_approval_threshold:g})."
    )
    for agent_name in sorted(summary.agents_by_name):
        print(f"  - Agent ready: {agent_name}")
    if summary.newly_issued_api_keys:
        print("\nOne-time API keys for newly created agents (store securely; hashed in DB):")
        for agent_name, raw_key in summary.newly_issued_api_keys.items():
            print(f"  {agent_name}: {raw_key}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
