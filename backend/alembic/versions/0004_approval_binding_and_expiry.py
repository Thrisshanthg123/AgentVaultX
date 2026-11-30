"""Add sql_params_hash and expires_at columns to approval_requests.

Revision ID: 0004_approval_binding_and_expiry
Revises: 0003_passkey_webauthn
Create Date: 2026-11-30 08:22:00

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0004_approval_binding_and_expiry"
down_revision: Union[str, None] = "0003_passkey_webauthn"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("approval_requests", schema=None) as batch_op:
        batch_op.add_column(sa.Column("sql_params_hash", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_index(
            "ix_approval_requests_expires_at", ["expires_at"], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table("approval_requests", schema=None) as batch_op:
        batch_op.drop_index("ix_approval_requests_expires_at")
        batch_op.drop_column("expires_at")
        batch_op.drop_column("sql_params_hash")
