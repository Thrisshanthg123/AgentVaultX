"""SQLAlchemy 2.x models for AgentVaultX metadata database (agentvaultx_meta.db)."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class User(Base):
    """Admin/auditor user account created via bootstrap script."""

    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("username", name="uq_users_username"),
        UniqueConstraint("email", name="uq_users_email"),
        CheckConstraint("role IN ('admin', 'auditor')", name="valid_user_role"),
        Index("ix_users_username", "username"),
        Index("ix_users_email", "email"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="admin")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    token_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    created_agents: Mapped[List["Agent"]] = relationship(
        "Agent", back_populates="created_by_user", passive_deletes=True
    )
    created_databases: Mapped[List["DatabaseConnection"]] = relationship(
        "DatabaseConnection", back_populates="created_by_user", passive_deletes=True
    )
    created_policies: Mapped[List["Policy"]] = relationship(
        "Policy", back_populates="created_by_user", passive_deletes=True
    )
    reviewed_approvals: Mapped[List["ApprovalRequest"]] = relationship(
        "ApprovalRequest", back_populates="reviewed_by_user", passive_deletes=True
    )
    revoked_tokens: Mapped[List["RevokedToken"]] = relationship(
        "RevokedToken", back_populates="user", passive_deletes=True
    )
    passkey_credentials: Mapped[List["PasskeyCredential"]] = relationship(
        "PasskeyCredential", back_populates="user", passive_deletes=True
    )


class RevokedToken(Base):
    """Revoked JWT token identifier (jti) retained until token expiration."""

    __tablename__ = "revoked_tokens"
    __table_args__ = (
        UniqueConstraint("jti", name="uq_revoked_tokens_jti"),
        Index("ix_revoked_tokens_jti", "jti"),
        Index("ix_revoked_tokens_user_id", "user_id"),
        Index("ix_revoked_tokens_expires_at", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    jti: Mapped[str] = mapped_column(String(64), nullable=False)
    user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    user: Mapped[Optional["User"]] = relationship("User", back_populates="revoked_tokens")


class PasskeyCredential(Base):
    """Registered WebAuthn passkey credential bound to the private admin account."""

    __tablename__ = "passkey_credentials"
    __table_args__ = (
        UniqueConstraint("credential_id", name="uq_passkey_credentials_credential_id"),
        CheckConstraint("sign_count >= 0", name="non_negative_passkey_sign_count"),
        Index("ix_passkey_credentials_user_id", "user_id"),
        Index("ix_passkey_credentials_credential_id", "credential_id"),
        Index("ix_passkey_credentials_revoked_at", "revoked_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    credential_id: Mapped[str] = mapped_column(String(512), nullable=False)
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    sign_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    label: Mapped[str] = mapped_column(
        String(128), nullable=False, default="Primary Passkey"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    last_used_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    user: Mapped["User"] = relationship("User", back_populates="passkey_credentials")


class PasskeyEnrollmentCode(Base):
    """Single-use, short-lived passkey enrollment code stored strictly as a SHA-256 hash."""

    __tablename__ = "passkey_enrollment_codes"
    __table_args__ = (
        UniqueConstraint("code_hash", name="uq_passkey_enrollment_codes_code_hash"),
        Index("ix_passkey_enrollment_codes_code_hash", "code_hash"),
        Index("ix_passkey_enrollment_codes_user_id", "user_id"),
        Index("ix_passkey_enrollment_codes_expires_at", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class WebAuthnChallenge(Base):
    """Server-side single-use WebAuthn ceremony challenge deleted immediately upon verification."""

    __tablename__ = "webauthn_challenges"
    __table_args__ = (
        UniqueConstraint("challenge_id", name="uq_webauthn_challenges_challenge_id"),
        CheckConstraint(
            "ceremony_type IN ('registration', 'authentication')",
            name="valid_webauthn_ceremony_type",
        ),
        Index("ix_webauthn_challenges_challenge_id", "challenge_id"),
        Index("ix_webauthn_challenges_expires_at", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    challenge_id: Mapped[str] = mapped_column(String(64), nullable=False)
    ceremony_type: Mapped[str] = mapped_column(String(32), nullable=False)
    challenge_b64: Mapped[str] = mapped_column(String(256), nullable=False)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    enrollment_code_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("passkey_enrollment_codes.id", ondelete="CASCADE"),
        nullable=True,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class DatabaseConnection(Base):
    """Protected target database registration with encrypted connection details."""

    __tablename__ = "database_connections"
    __table_args__ = (
        UniqueConstraint("name", name="uq_database_connections_name"),
        CheckConstraint(
            "database_type IN ('sqlite', 'postgresql')",
            name="valid_database_type",
        ),
        Index("ix_database_connections_name", "name"),
        Index("ix_database_connections_database_type", "database_type"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    database_type: Mapped[str] = mapped_column(String(32), nullable=False, default="sqlite")
    encrypted_connection_url: Mapped[str] = mapped_column(Text, nullable=False)
    sensitive_tables: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by_user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    created_by_user: Mapped[Optional["User"]] = relationship(
        "User", back_populates="created_databases"
    )
    agents: Mapped[List["Agent"]] = relationship(
        "Agent", back_populates="database_connection", passive_deletes=True
    )
    policies: Mapped[List["Policy"]] = relationship(
        "Policy", back_populates="database_connection", passive_deletes=True
    )
    query_requests: Mapped[List["QueryRequest"]] = relationship(
        "QueryRequest", back_populates="database_connection", passive_deletes=True
    )


class Agent(Base):
    """AI Agent identity with hashed API key and scoped table/operation permissions."""

    __tablename__ = "agents"
    __table_args__ = (
        UniqueConstraint("name", name="uq_agents_name"),
        UniqueConstraint("api_key_hash", name="uq_agents_api_key_hash"),
        CheckConstraint(
            "access_mode IN ('read_only', 'read_write')",
            name="valid_agent_access_mode",
        ),
        Index("ix_agents_name", "name"),
        Index("ix_agents_api_key_prefix", "api_key_prefix"),
        Index("ix_agents_api_key_hash", "api_key_hash"),
        Index("ix_agents_database_connection_id", "database_connection_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    api_key_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    api_key_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    access_mode: Mapped[str] = mapped_column(
        String(32), nullable=False, default="read_only"
    )
    allowed_tables: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    denied_tables: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    database_connection_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("database_connections.id", ondelete="SET NULL"),
        nullable=True,
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_by_user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    database_connection: Mapped[Optional["DatabaseConnection"]] = relationship(
        "DatabaseConnection", back_populates="agents"
    )
    created_by_user: Mapped[Optional["User"]] = relationship(
        "User", back_populates="created_agents"
    )
    policies: Mapped[List["Policy"]] = relationship(
        "Policy", back_populates="agent", passive_deletes=True
    )
    query_requests: Mapped[List["QueryRequest"]] = relationship(
        "QueryRequest", back_populates="agent", passive_deletes=True
    )


class Policy(Base):
    """Fine-grained access control rule evaluated by the default-deny policy engine."""

    __tablename__ = "policies"
    __table_args__ = (
        UniqueConstraint("name", name="uq_policies_name"),
        CheckConstraint(
            "effect IN ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL')",
            name="valid_policy_effect",
        ),
        CheckConstraint("priority >= 1 AND priority <= 10000", name="valid_policy_priority"),
        Index("ix_policies_name", "name"),
        Index("ix_policies_agent_id", "agent_id"),
        Index("ix_policies_database_connection_id", "database_connection_id"),
        Index("ix_policies_priority", "priority"),
        Index("ix_policies_is_active", "is_active"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    agent_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=True
    )
    database_connection_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("database_connections.id", ondelete="CASCADE"),
        nullable=True,
    )
    effect: Mapped[str] = mapped_column(String(32), nullable=False)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    allowed_operations: Mapped[List[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    target_tables: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    conditions: Mapped[Dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by_user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    agent: Mapped[Optional["Agent"]] = relationship("Agent", back_populates="policies")
    database_connection: Mapped[Optional["DatabaseConnection"]] = relationship(
        "DatabaseConnection", back_populates="policies"
    )
    created_by_user: Mapped[Optional["User"]] = relationship(
        "User", back_populates="created_policies"
    )


class QueryRequest(Base):
    """Evaluated SQL query request from an agent with policy decision and risk assessment."""

    __tablename__ = "query_requests"
    __table_args__ = (
        CheckConstraint(
            "decision IN ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL')",
            name="valid_query_decision",
        ),
        CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100",
            name="valid_query_risk_score",
        ),
        CheckConstraint(
            "risk_category IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="valid_query_risk_category",
        ),
        CheckConstraint(
            "execution_status IN ('NOT_EXECUTED', 'PENDING_APPROVAL', 'EXECUTED', 'FAILED', 'REJECTED', 'SIMULATED')",
            name="valid_query_execution_status",
        ),
        Index("ix_query_requests_agent_id", "agent_id"),
        Index("ix_query_requests_database_connection_id", "database_connection_id"),
        Index("ix_query_requests_decision", "decision"),
        Index("ix_query_requests_risk_category", "risk_category"),
        Index("ix_query_requests_execution_status", "execution_status"),
        Index("ix_query_requests_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    database_connection_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("database_connections.id", ondelete="CASCADE"),
        nullable=False,
    )
    raw_sql: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_sql: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    operation_type: Mapped[str] = mapped_column(String(32), nullable=False)
    tables_accessed: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    touches_sensitive_table: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    parameters: Mapped[Dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    triggered_policy_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("policies.id", ondelete="SET NULL"), nullable=True
    )
    decision_reason: Mapped[str] = mapped_column(Text, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_category: Mapped[str] = mapped_column(String(32), nullable=False, default="LOW")
    risk_rules_triggered: Mapped[List[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    risk_explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    execution_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="NOT_EXECUTED"
    )
    rows_affected: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    result_preview: Mapped[Optional[Any]] = mapped_column(JSON, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    executed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    agent: Mapped["Agent"] = relationship("Agent", back_populates="query_requests")
    database_connection: Mapped["DatabaseConnection"] = relationship(
        "DatabaseConnection", back_populates="query_requests"
    )
    triggered_policy: Mapped[Optional["Policy"]] = relationship("Policy")
    approval_request: Mapped[Optional["ApprovalRequest"]] = relationship(
        "ApprovalRequest", back_populates="query_request", uselist=False, passive_deletes=True
    )


class ApprovalRequest(Base):
    """Backend-enforced admin approval gate for REQUIRE_APPROVAL queries."""

    __tablename__ = "approval_requests"
    __table_args__ = (
        UniqueConstraint("query_request_id", name="uq_approval_requests_query_request_id"),
        CheckConstraint(
            "status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')",
            name="valid_approval_status",
        ),
        CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100",
            name="valid_approval_risk_score",
        ),
        CheckConstraint(
            "risk_category IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="valid_approval_risk_category",
        ),
        Index("ix_approval_requests_query_request_id", "query_request_id"),
        Index("ix_approval_requests_agent_id", "agent_id"),
        Index("ix_approval_requests_status", "status"),
        Index("ix_approval_requests_created_at", "created_at"),
        Index("ix_approval_requests_expires_at", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    query_request_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("query_requests.id", ondelete="CASCADE"), nullable=False
    )
    agent_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    database_connection_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("database_connections.id", ondelete="CASCADE"),
        nullable=False,
    )
    triggered_policy_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("policies.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_category: Mapped[str] = mapped_column(
        String(32), nullable=False, default="MEDIUM"
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    sql_params_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    reviewed_by_user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    review_comment: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    execution_result: Mapped[Optional[Any]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    executed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    query_request: Mapped["QueryRequest"] = relationship(
        "QueryRequest", back_populates="approval_request"
    )
    agent: Mapped["Agent"] = relationship("Agent")
    database_connection: Mapped["DatabaseConnection"] = relationship("DatabaseConnection")
    triggered_policy: Mapped[Optional["Policy"]] = relationship("Policy")
    reviewed_by_user: Mapped[Optional["User"]] = relationship(
        "User", back_populates="reviewed_approvals"
    )


class AuditLog(Base):
    """Immutable persistent audit log recording every decision and security event."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        CheckConstraint(
            "actor_type IN ('agent', 'admin', 'system')",
            name="valid_audit_actor_type",
        ),
        CheckConstraint(
            "decision IS NULL OR decision IN ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL')",
            name="valid_audit_decision",
        ),
        CheckConstraint(
            "risk_category IS NULL OR risk_category IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="valid_audit_risk_category",
        ),
        Index("ix_audit_logs_event_type", "event_type"),
        Index("ix_audit_logs_actor_type", "actor_type"),
        Index("ix_audit_logs_agent_id", "agent_id"),
        Index("ix_audit_logs_user_id", "user_id"),
        Index("ix_audit_logs_query_request_id", "query_request_id"),
        Index("ix_audit_logs_decision", "decision"),
        Index("ix_audit_logs_risk_category", "risk_category"),
        Index("ix_audit_logs_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    agent_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("agents.id", ondelete="SET NULL"), nullable=True
    )
    user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    database_connection_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("database_connections.id", ondelete="SET NULL"),
        nullable=True,
    )
    query_request_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("query_requests.id", ondelete="SET NULL"), nullable=True
    )
    policy_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("policies.id", ondelete="SET NULL"), nullable=True
    )
    sql_statement: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    decision: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    risk_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    risk_category: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    details: Mapped[Dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class SandboxSession(Base):
    """Isolated sandbox simulation record capturing before/after state and rollback status."""

    __tablename__ = "sandbox_sessions"
    __table_args__ = (
        CheckConstraint(
            "policy_decision IN ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL')",
            name="valid_sandbox_policy_decision",
        ),
        CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100",
            name="valid_sandbox_risk_score",
        ),
        CheckConstraint(
            "risk_category IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="valid_sandbox_risk_category",
        ),
        CheckConstraint(
            "execution_mode_label IN ('SIMULATED', 'APPROVED', 'ACTUALLY_EXECUTED')",
            name="valid_sandbox_execution_mode_label",
        ),
        CheckConstraint(
            "status IN ('COMPLETED', 'BLOCKED', 'TIMEOUT', 'ERROR')",
            name="valid_sandbox_status",
        ),
        Index("ix_sandbox_sessions_agent_id", "agent_id"),
        Index("ix_sandbox_sessions_database_connection_id", "database_connection_id"),
        Index("ix_sandbox_sessions_status", "status"),
        Index("ix_sandbox_sessions_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("agents.id", ondelete="SET NULL"), nullable=True
    )
    database_connection_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("database_connections.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_by_user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    query_request_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("query_requests.id", ondelete="SET NULL"), nullable=True
    )
    raw_sql: Mapped[str] = mapped_column(Text, nullable=False)
    operation_type: Mapped[str] = mapped_column(String(32), nullable=False)
    tables_accessed: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    policy_decision: Mapped[str] = mapped_column(String(32), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_category: Mapped[str] = mapped_column(String(32), nullable=False, default="LOW")
    execution_mode_label: Mapped[str] = mapped_column(
        String(32), nullable=False, default="SIMULATED"
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="COMPLETED")
    rolled_back: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    rows_affected: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    before_state: Mapped[Dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    after_state: Mapped[Dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    query_output: Mapped[List[Any]] = mapped_column(JSON, nullable=False, default=list)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
