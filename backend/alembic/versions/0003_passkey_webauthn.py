"""Add passkey_credentials, passkey_enrollment_codes, and webauthn_challenges tables.

Revision ID: 0003_passkey_webauthn
Revises: 0002_auth_revoked_tokens
Create Date: 2026-11-28 15:08:00

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0003_passkey_webauthn"
down_revision: Union[str, None] = "0002_auth_revoked_tokens"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "passkey_credentials",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("credential_id", sa.String(length=512), nullable=False),
        sa.Column("public_key", sa.Text(), nullable=False),
        sa.Column("sign_count", sa.Integer(), nullable=False),
        sa.Column("label", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "sign_count >= 0",
            name=op.f("ck_passkey_credentials_non_negative_passkey_sign_count"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_passkey_credentials_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_passkey_credentials")),
        sa.UniqueConstraint("credential_id", name="uq_passkey_credentials_credential_id"),
    )
    with op.batch_alter_table("passkey_credentials", schema=None) as batch_op:
        batch_op.create_index(
            "ix_passkey_credentials_credential_id", ["credential_id"], unique=False
        )
        batch_op.create_index(
            "ix_passkey_credentials_revoked_at", ["revoked_at"], unique=False
        )
        batch_op.create_index(
            "ix_passkey_credentials_user_id", ["user_id"], unique=False
        )

    op.create_table(
        "passkey_enrollment_codes",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_passkey_enrollment_codes_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_passkey_enrollment_codes")),
        sa.UniqueConstraint("code_hash", name="uq_passkey_enrollment_codes_code_hash"),
    )
    with op.batch_alter_table("passkey_enrollment_codes", schema=None) as batch_op:
        batch_op.create_index(
            "ix_passkey_enrollment_codes_code_hash", ["code_hash"], unique=False
        )
        batch_op.create_index(
            "ix_passkey_enrollment_codes_expires_at", ["expires_at"], unique=False
        )
        batch_op.create_index(
            "ix_passkey_enrollment_codes_user_id", ["user_id"], unique=False
        )

    op.create_table(
        "webauthn_challenges",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("challenge_id", sa.String(length=64), nullable=False),
        sa.Column("ceremony_type", sa.String(length=32), nullable=False),
        sa.Column("challenge_b64", sa.String(length=256), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("enrollment_code_id", sa.Integer(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "ceremony_type IN ('registration', 'authentication')",
            name=op.f("ck_webauthn_challenges_valid_webauthn_ceremony_type"),
        ),
        sa.ForeignKeyConstraint(
            ["enrollment_code_id"],
            ["passkey_enrollment_codes.id"],
            name=op.f("fk_webauthn_challenges_enrollment_code_id_passkey_enrollment_codes"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_webauthn_challenges_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_webauthn_challenges")),
        sa.UniqueConstraint("challenge_id", name="uq_webauthn_challenges_challenge_id"),
    )
    with op.batch_alter_table("webauthn_challenges", schema=None) as batch_op:
        batch_op.create_index(
            "ix_webauthn_challenges_challenge_id", ["challenge_id"], unique=False
        )
        batch_op.create_index(
            "ix_webauthn_challenges_expires_at", ["expires_at"], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table("webauthn_challenges", schema=None) as batch_op:
        batch_op.drop_index("ix_webauthn_challenges_expires_at")
        batch_op.drop_index("ix_webauthn_challenges_challenge_id")
    op.drop_table("webauthn_challenges")

    with op.batch_alter_table("passkey_enrollment_codes", schema=None) as batch_op:
        batch_op.drop_index("ix_passkey_enrollment_codes_user_id")
        batch_op.drop_index("ix_passkey_enrollment_codes_expires_at")
        batch_op.drop_index("ix_passkey_enrollment_codes_code_hash")
    op.drop_table("passkey_enrollment_codes")

    with op.batch_alter_table("passkey_credentials", schema=None) as batch_op:
        batch_op.drop_index("ix_passkey_credentials_user_id")
        batch_op.drop_index("ix_passkey_credentials_revoked_at")
        batch_op.drop_index("ix_passkey_credentials_credential_id")
    op.drop_table("passkey_credentials")
