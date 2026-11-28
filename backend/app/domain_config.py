"""Canonical domain table classification for AgentVaultX.

Single source of truth imported by the demo seeder, SQL validator, policy engine,
risk engine, and database registration services.
"""

from typing import FrozenSet, Iterable

DEMO_ALL_TABLES: FrozenSet[str] = frozenset(
    {
        "customers",
        "products",
        "inventory",
        "drivers",
        "orders",
        "order_items",
        "shipments",
        "payments",
        "refunds",
    }
)

# Sensitive tables containing PII, payment instruments, or courier credentials.
SENSITIVE_TABLES: FrozenSet[str] = frozenset(
    {
        "customers",
        "payments",
        "drivers",
    }
)


def is_sensitive_table(
    table_name: str, extra_sensitive_tables: Iterable[str] = ()
) -> bool:
    """Return True if table_name is marked sensitive globally or per database connection."""
    normalized = (table_name or "").strip().lower()
    if not normalized:
        return False
    if normalized in SENSITIVE_TABLES:
        return True
    extra_normalized = {t.strip().lower() for t in extra_sensitive_tables if t and t.strip()}
    return normalized in extra_normalized
