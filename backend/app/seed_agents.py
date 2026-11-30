"""Standalone seed script for the three example AI agents (`support-agent`, `refund-agent`, `inventory-agent`).

Usage (from `backend/` directory):
    python -m app.seed_agents
    python -m app.seed_agents --rotate-keys

Or from repository root:
    python demo/seed_agents.py
    python demo/seed_agents.py --rotate-keys

Security & design guarantees:
- Executed ONLY manually via CLI — NEVER automatically on FastAPI startup.
- Generates cryptographically random API keys stored strictly as `(api_key_prefix, api_key_hash)`.
- Prints each newly issued API key ONCE to stdout and never prints existing keys on subsequent runs
  (unless `--rotate-keys` is explicitly passed to issue fresh keys).
- Ensures the seeded policies exist and links every matching seeded policy to its corresponding agent.
"""

from dataclasses import dataclass
import sys
from typing import Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import Base, get_meta_engine, get_session_factory
from app.models import Agent, AuditLog, DatabaseConnection, Policy
from app.security.api_keys import generate_agent_api_key
from app.seed_policies import (
    ensure_demo_database_connection,
    seed_example_agents_and_policies,
)

EXAMPLE_AGENT_NAMES = ("support-agent", "refund-agent", "inventory-agent")


@dataclass(frozen=True)
class SeedAgentsSummary:
    """Summary returned after seeding the three example agents and linking policies."""

    database_connection_id: int
    agents_by_name: Dict[str, Agent]
    linked_policy_names_by_agent: Dict[str, List[str]]
    newly_issued_api_keys: Dict[str, str]


def seed_example_agents(
    db: Session,
    *,
    database_connection: Optional[DatabaseConnection] = None,
    rotate_existing_keys: bool = False,
) -> SeedAgentsSummary:
    """Seed `support-agent`, `refund-agent`, and `inventory-agent`, linking them to seeded policies."""
    policy_summary = seed_example_agents_and_policies(
        db,
        database_connection=database_connection,
    )
    newly_issued_keys: Dict[str, str] = dict(policy_summary.newly_issued_api_keys)

    if rotate_existing_keys:
        for agent_name, agent in policy_summary.agents_by_name.items():
            if agent_name not in policy_summary.newly_issued_api_keys:
                raw_key, new_prefix, new_hash = generate_agent_api_key()
                agent.api_key_prefix = new_prefix
                agent.api_key_hash = new_hash
                agent.revoked_at = None
                agent.is_active = True
                newly_issued_keys[agent_name] = raw_key
        db.flush()

    # Link any pre-existing policies matching `<agent_name>-*` or `<agent_name>_*` as well
    all_policies = db.execute(select(Policy)).scalars().all()
    linked_by_agent: Dict[str, List[str]] = {name: [] for name in EXAMPLE_AGENT_NAMES}

    for pol in all_policies:
        for agent_name, agent in policy_summary.agents_by_name.items():
            if pol.agent_id == agent.id or pol.name.startswith(
                (f"{agent_name}-", f"{agent_name}_")
            ):
                if pol.agent_id != agent.id:
                    pol.agent_id = agent.id
                if pol.database_connection_id is None:
                    pol.database_connection_id = policy_summary.database_connection_id
                if pol.name not in linked_by_agent[agent_name]:
                    linked_by_agent[agent_name].append(pol.name)

    for names_list in linked_by_agent.values():
        names_list.sort()

    db.add(
        AuditLog(
            event_type="EXAMPLE_AGENTS_SEEDED",
            actor_type="system",
            database_connection_id=policy_summary.database_connection_id,
            reason="Seeded example agents (support-agent, refund-agent, inventory-agent) and linked policies",
            details={
                "agents": {
                    name: {
                        "id": ag.id,
                        "api_key_prefix": ag.api_key_prefix,
                        "linked_policies": linked_by_agent[name],
                    }
                    for name, ag in policy_summary.agents_by_name.items()
                },
                "keys_issued_count": len(newly_issued_keys),
                "rotated_existing_keys": rotate_existing_keys,
            },
        )
    )
    db.commit()

    for ag in policy_summary.agents_by_name.values():
        db.refresh(ag)

    return SeedAgentsSummary(
        database_connection_id=policy_summary.database_connection_id,
        agents_by_name=policy_summary.agents_by_name,
        linked_policy_names_by_agent=linked_by_agent,
        newly_issued_api_keys=newly_issued_keys,
    )


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for `python -m app.seed_agents`."""
    args = sys.argv[1:] if argv is None else list(argv)
    if args and args != ["--rotate-keys"]:
        print(
            "Error: Unsupported arguments. Usage: python -m app.seed_agents [--rotate-keys]",
            file=sys.stderr,
        )
        return 2

    rotate_existing = args == ["--rotate-keys"]

    try:
        engine = get_meta_engine()
        Base.metadata.create_all(bind=engine)
        session_factory = get_session_factory()
        with session_factory() as db:
            db_conn = ensure_demo_database_connection(db)
            summary = seed_example_agents(
                db,
                database_connection=db_conn,
                rotate_existing_keys=rotate_existing,
            )
    except Exception as exc:
        print(f"Error seeding example agents: {type(exc).__name__}", file=sys.stderr)
        return 1

    print(
        f"Seeded {len(summary.agents_by_name)} example agents linked to database connection "
        f"id={summary.database_connection_id}:"
    )
    for agent_name in EXAMPLE_AGENT_NAMES:
        agent = summary.agents_by_name[agent_name]
        linked_count = len(summary.linked_policy_names_by_agent[agent_name])
        print(
            f"  - {agent_name} (id={agent.id}, prefix={agent.api_key_prefix}, "
            f"mode={agent.access_mode}, linked_policies={linked_count})"
        )

    if summary.newly_issued_api_keys:
        print("\nOne-time API keys (shown ONCE — store securely; only Argon2id hashes are saved):")
        for agent_name in EXAMPLE_AGENT_NAMES:
            if agent_name in summary.newly_issued_api_keys:
                print(f"  {agent_name}: {summary.newly_issued_api_keys[agent_name]}")
    else:
        print(
            "\nAll example agents already existed; existing API keys were not re-displayed. "
            "Pass --rotate-keys to issue and print new keys."
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
