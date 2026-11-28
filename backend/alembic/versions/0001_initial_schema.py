"""Initial AgentVaultX metadata schema (8 tables with constraints and indexes).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-11-28 12:20:00

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("token_version", sa.Integer(), nullable=False),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("role IN ('admin', 'auditor')", name=op.f("ck_users_valid_user_role")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("email", name="uq_users_email"),
        sa.UniqueConstraint("username", name="uq_users_username"),
    )
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.create_index("ix_users_email", ["email"], unique=False)
        batch_op.create_index("ix_users_username", ["username"], unique=False)

    op.create_table(
        "database_connections",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("database_type", sa.String(length=32), nullable=False),
        sa.Column("encrypted_connection_url", sa.Text(), nullable=False),
        sa.Column("sensitive_tables", sa.JSON(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_by_user_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "database_type IN ('sqlite', 'postgresql')",
            name=op.f("ck_database_connections_valid_database_type"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name=op.f("fk_database_connections_created_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_database_connections")),
        sa.UniqueConstraint("name", name="uq_database_connections_name"),
    )
    with op.batch_alter_table("database_connections", schema=None) as batch_op:
        batch_op.create_index(
            "ix_database_connections_database_type", ["database_type"], unique=False
        )
        batch_op.create_index("ix_database_connections_name", ["name"], unique=False)

    op.create_table(
        "agents",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("api_key_prefix", sa.String(length=24), nullable=False),
        sa.Column("api_key_hash", sa.String(length=255), nullable=False),
        sa.Column("access_mode", sa.String(length=32), nullable=False),
        sa.Column("allowed_tables", sa.JSON(), nullable=False),
        sa.Column("denied_tables", sa.JSON(), nullable=False),
        sa.Column("database_connection_id", sa.Integer(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by_user_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "access_mode IN ('read_only', 'read_write')",
            name=op.f("ck_agents_valid_agent_access_mode"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name=op.f("fk_agents_created_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["database_connection_id"],
            ["database_connections.id"],
            name=op.f("fk_agents_database_connection_id_database_connections"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_agents")),
        sa.UniqueConstraint("api_key_hash", name="uq_agents_api_key_hash"),
        sa.UniqueConstraint("name", name="uq_agents_name"),
    )
    with op.batch_alter_table("agents", schema=None) as batch_op:
        batch_op.create_index("ix_agents_api_key_hash", ["api_key_hash"], unique=False)
        batch_op.create_index("ix_agents_api_key_prefix", ["api_key_prefix"], unique=False)
        batch_op.create_index(
            "ix_agents_database_connection_id", ["database_connection_id"], unique=False
        )
        batch_op.create_index("ix_agents_name", ["name"], unique=False)

    op.create_table(
        "policies",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("agent_id", sa.Integer(), nullable=True),
        sa.Column("database_connection_id", sa.Integer(), nullable=True),
        sa.Column("effect", sa.String(length=32), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("allowed_operations", sa.JSON(), nullable=False),
        sa.Column("target_tables", sa.JSON(), nullable=False),
        sa.Column("conditions", sa.JSON(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_by_user_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "effect IN ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL')",
            name=op.f("ck_policies_valid_policy_effect"),
        ),
        sa.CheckConstraint(
            "priority >= 1 AND priority <= 10000",
            name=op.f("ck_policies_valid_policy_priority"),
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["agents.id"],
            name=op.f("fk_policies_agent_id_agents"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name=op.f("fk_policies_created_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["database_connection_id"],
            ["database_connections.id"],
            name=op.f("fk_policies_database_connection_id_database_connections"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policies")),
        sa.UniqueConstraint("name", name="uq_policies_name"),
    )
    with op.batch_alter_table("policies", schema=None) as batch_op:
        batch_op.create_index("ix_policies_agent_id", ["agent_id"], unique=False)
        batch_op.create_index(
            "ix_policies_database_connection_id", ["database_connection_id"], unique=False
        )
        batch_op.create_index("ix_policies_is_active", ["is_active"], unique=False)
        batch_op.create_index("ix_policies_name", ["name"], unique=False)
        batch_op.create_index("ix_policies_priority", ["priority"], unique=False)

    op.create_table(
        "query_requests",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("agent_id", sa.Integer(), nullable=False),
        sa.Column("database_connection_id", sa.Integer(), nullable=False),
        sa.Column("raw_sql", sa.Text(), nullable=False),
        sa.Column("normalized_sql", sa.Text(), nullable=True),
        sa.Column("operation_type", sa.String(length=32), nullable=False),
        sa.Column("tables_accessed", sa.JSON(), nullable=False),
        sa.Column("touches_sensitive_table", sa.Boolean(), nullable=False),
        sa.Column("parameters", sa.JSON(), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("triggered_policy_id", sa.Integer(), nullable=True),
        sa.Column("decision_reason", sa.Text(), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("risk_category", sa.String(length=32), nullable=False),
        sa.Column("risk_rules_triggered", sa.JSON(), nullable=False),
        sa.Column("risk_explanation", sa.Text(), nullable=False),
        sa.Column("execution_status", sa.String(length=32), nullable=False),
        sa.Column("rows_affected", sa.Integer(), nullable=True),
        sa.Column("result_preview", sa.JSON(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "decision IN ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL')",
            name=op.f("ck_query_requests_valid_query_decision"),
        ),
        sa.CheckConstraint(
            "execution_status IN ('NOT_EXECUTED', 'PENDING_APPROVAL', 'EXECUTED', 'FAILED', 'REJECTED', 'SIMULATED')",
            name=op.f("ck_query_requests_valid_query_execution_status"),
        ),
        sa.CheckConstraint(
            "risk_category IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name=op.f("ck_query_requests_valid_query_risk_category"),
        ),
        sa.CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100",
            name=op.f("ck_query_requests_valid_query_risk_score"),
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["agents.id"],
            name=op.f("fk_query_requests_agent_id_agents"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["database_connection_id"],
            ["database_connections.id"],
            name=op.f("fk_query_requests_database_connection_id_database_connections"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["triggered_policy_id"],
            ["policies.id"],
            name=op.f("fk_query_requests_triggered_policy_id_policies"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_query_requests")),
    )
    with op.batch_alter_table("query_requests", schema=None) as batch_op:
        batch_op.create_index("ix_query_requests_agent_id", ["agent_id"], unique=False)
        batch_op.create_index("ix_query_requests_created_at", ["created_at"], unique=False)
        batch_op.create_index(
            "ix_query_requests_database_connection_id",
            ["database_connection_id"],
            unique=False,
        )
        batch_op.create_index("ix_query_requests_decision", ["decision"], unique=False)
        batch_op.create_index(
            "ix_query_requests_execution_status", ["execution_status"], unique=False
        )
        batch_op.create_index(
            "ix_query_requests_risk_category", ["risk_category"], unique=False
        )

    op.create_table(
        "approval_requests",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("query_request_id", sa.Integer(), nullable=False),
        sa.Column("agent_id", sa.Integer(), nullable=False),
        sa.Column("database_connection_id", sa.Integer(), nullable=False),
        sa.Column("triggered_policy_id", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("risk_category", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("reviewed_by_user_id", sa.Integer(), nullable=True),
        sa.Column("review_comment", sa.Text(), nullable=True),
        sa.Column("execution_result", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "risk_category IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name=op.f("ck_approval_requests_valid_approval_risk_category"),
        ),
        sa.CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100",
            name=op.f("ck_approval_requests_valid_approval_risk_score"),
        ),
        sa.CheckConstraint(
            "status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')",
            name=op.f("ck_approval_requests_valid_approval_status"),
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["agents.id"],
            name=op.f("fk_approval_requests_agent_id_agents"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["database_connection_id"],
            ["database_connections.id"],
            name=op.f("fk_approval_requests_database_connection_id_database_connections"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["query_request_id"],
            ["query_requests.id"],
            name=op.f("fk_approval_requests_query_request_id_query_requests"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["reviewed_by_user_id"],
            ["users.id"],
            name=op.f("fk_approval_requests_reviewed_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["triggered_policy_id"],
            ["policies.id"],
            name=op.f("fk_approval_requests_triggered_policy_id_policies"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_approval_requests")),
        sa.UniqueConstraint(
            "query_request_id", name="uq_approval_requests_query_request_id"
        ),
    )
    with op.batch_alter_table("approval_requests", schema=None) as batch_op:
        batch_op.create_index("ix_approval_requests_agent_id", ["agent_id"], unique=False)
        batch_op.create_index(
            "ix_approval_requests_created_at", ["created_at"], unique=False
        )
        batch_op.create_index(
            "ix_approval_requests_query_request_id", ["query_request_id"], unique=False
        )
        batch_op.create_index("ix_approval_requests_status", ["status"], unique=False)

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("actor_type", sa.String(length=32), nullable=False),
        sa.Column("agent_id", sa.Integer(), nullable=True),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("database_connection_id", sa.Integer(), nullable=True),
        sa.Column("query_request_id", sa.Integer(), nullable=True),
        sa.Column("policy_id", sa.Integer(), nullable=True),
        sa.Column("sql_statement", sa.Text(), nullable=True),
        sa.Column("decision", sa.String(length=32), nullable=True),
        sa.Column("risk_score", sa.Integer(), nullable=True),
        sa.Column("risk_category", sa.String(length=32), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "actor_type IN ('agent', 'admin', 'system')",
            name=op.f("ck_audit_logs_valid_audit_actor_type"),
        ),
        sa.CheckConstraint(
            "decision IS NULL OR decision IN ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL')",
            name=op.f("ck_audit_logs_valid_audit_decision"),
        ),
        sa.CheckConstraint(
            "risk_category IS NULL OR risk_category IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name=op.f("ck_audit_logs_valid_audit_risk_category"),
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["agents.id"],
            name=op.f("fk_audit_logs_agent_id_agents"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["database_connection_id"],
            ["database_connections.id"],
            name=op.f("fk_audit_logs_database_connection_id_database_connections"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["policies.id"],
            name=op.f("fk_audit_logs_policy_id_policies"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["query_request_id"],
            ["query_requests.id"],
            name=op.f("fk_audit_logs_query_request_id_query_requests"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_audit_logs_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_logs")),
    )
    with op.batch_alter_table("audit_logs", schema=None) as batch_op:
        batch_op.create_index("ix_audit_logs_actor_type", ["actor_type"], unique=False)
        batch_op.create_index("ix_audit_logs_agent_id", ["agent_id"], unique=False)
        batch_op.create_index("ix_audit_logs_created_at", ["created_at"], unique=False)
        batch_op.create_index("ix_audit_logs_decision", ["decision"], unique=False)
        batch_op.create_index("ix_audit_logs_event_type", ["event_type"], unique=False)
        batch_op.create_index(
            "ix_audit_logs_query_request_id", ["query_request_id"], unique=False
        )
        batch_op.create_index(
            "ix_audit_logs_risk_category", ["risk_category"], unique=False
        )
        batch_op.create_index("ix_audit_logs_user_id", ["user_id"], unique=False)

    op.create_table(
        "sandbox_sessions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("agent_id", sa.Integer(), nullable=True),
        sa.Column("database_connection_id", sa.Integer(), nullable=True),
        sa.Column("created_by_user_id", sa.Integer(), nullable=True),
        sa.Column("query_request_id", sa.Integer(), nullable=True),
        sa.Column("raw_sql", sa.Text(), nullable=False),
        sa.Column("operation_type", sa.String(length=32), nullable=False),
        sa.Column("tables_accessed", sa.JSON(), nullable=False),
        sa.Column("policy_decision", sa.String(length=32), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("risk_category", sa.String(length=32), nullable=False),
        sa.Column("execution_mode_label", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("rolled_back", sa.Boolean(), nullable=False),
        sa.Column("rows_affected", sa.Integer(), nullable=False),
        sa.Column("before_state", sa.JSON(), nullable=False),
        sa.Column("after_state", sa.JSON(), nullable=False),
        sa.Column("query_output", sa.JSON(), nullable=False),
        sa.Column("duration_ms", sa.Float(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "execution_mode_label IN ('SIMULATED', 'APPROVED', 'ACTUALLY_EXECUTED')",
            name=op.f("ck_sandbox_sessions_valid_sandbox_execution_mode_label"),
        ),
        sa.CheckConstraint(
            "policy_decision IN ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL')",
            name=op.f("ck_sandbox_sessions_valid_sandbox_policy_decision"),
        ),
        sa.CheckConstraint(
            "risk_category IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name=op.f("ck_sandbox_sessions_valid_sandbox_risk_category"),
        ),
        sa.CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100",
            name=op.f("ck_sandbox_sessions_valid_sandbox_risk_score"),
        ),
        sa.CheckConstraint(
            "status IN ('COMPLETED', 'BLOCKED', 'TIMEOUT', 'ERROR')",
            name=op.f("ck_sandbox_sessions_valid_sandbox_status"),
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["agents.id"],
            name=op.f("fk_sandbox_sessions_agent_id_agents"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name=op.f("fk_sandbox_sessions_created_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["database_connection_id"],
            ["database_connections.id"],
            name=op.f("fk_sandbox_sessions_database_connection_id_database_connections"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["query_request_id"],
            ["query_requests.id"],
            name=op.f("fk_sandbox_sessions_query_request_id_query_requests"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sandbox_sessions")),
    )
    with op.batch_alter_table("sandbox_sessions", schema=None) as batch_op:
        batch_op.create_index("ix_sandbox_sessions_agent_id", ["agent_id"], unique=False)
        batch_op.create_index(
            "ix_sandbox_sessions_created_at", ["created_at"], unique=False
        )
        batch_op.create_index(
            "ix_sandbox_sessions_database_connection_id",
            ["database_connection_id"],
            unique=False,
        )
        batch_op.create_index("ix_sandbox_sessions_status", ["status"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("sandbox_sessions", schema=None) as batch_op:
        batch_op.drop_index("ix_sandbox_sessions_status")
        batch_op.drop_index("ix_sandbox_sessions_database_connection_id")
        batch_op.drop_index("ix_sandbox_sessions_created_at")
        batch_op.drop_index("ix_sandbox_sessions_agent_id")
    op.drop_table("sandbox_sessions")

    with op.batch_alter_table("audit_logs", schema=None) as batch_op:
        batch_op.drop_index("ix_audit_logs_user_id")
        batch_op.drop_index("ix_audit_logs_risk_category")
        batch_op.drop_index("ix_audit_logs_query_request_id")
        batch_op.drop_index("ix_audit_logs_event_type")
        batch_op.drop_index("ix_audit_logs_decision")
        batch_op.drop_index("ix_audit_logs_created_at")
        batch_op.drop_index("ix_audit_logs_agent_id")
        batch_op.drop_index("ix_audit_logs_actor_type")
    op.drop_table("audit_logs")

    with op.batch_alter_table("approval_requests", schema=None) as batch_op:
        batch_op.drop_index("ix_approval_requests_status")
        batch_op.drop_index("ix_approval_requests_query_request_id")
        batch_op.drop_index("ix_approval_requests_created_at")
        batch_op.drop_index("ix_approval_requests_agent_id")
    op.drop_table("approval_requests")

    with op.batch_alter_table("query_requests", schema=None) as batch_op:
        batch_op.drop_index("ix_query_requests_risk_category")
        batch_op.drop_index("ix_query_requests_execution_status")
        batch_op.drop_index("ix_query_requests_decision")
        batch_op.drop_index("ix_query_requests_database_connection_id")
        batch_op.drop_index("ix_query_requests_created_at")
        batch_op.drop_index("ix_query_requests_agent_id")
    op.drop_table("query_requests")

    with op.batch_alter_table("policies", schema=None) as batch_op:
        batch_op.drop_index("ix_policies_priority")
        batch_op.drop_index("ix_policies_name")
        batch_op.drop_index("ix_policies_is_active")
        batch_op.drop_index("ix_policies_database_connection_id")
        batch_op.drop_index("ix_policies_agent_id")
    op.drop_table("policies")

    with op.batch_alter_table("agents", schema=None) as batch_op:
        batch_op.drop_index("ix_agents_name")
        batch_op.drop_index("ix_agents_database_connection_id")
        batch_op.drop_index("ix_agents_api_key_prefix")
        batch_op.drop_index("ix_agents_api_key_hash")
    op.drop_table("agents")

    with op.batch_alter_table("database_connections", schema=None) as batch_op:
        batch_op.drop_index("ix_database_connections_name")
        batch_op.drop_index("ix_database_connections_database_type")
    op.drop_table("database_connections")

    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.drop_index("ix_users_username")
        batch_op.drop_index("ix_users_email")
    op.drop_table("users")
