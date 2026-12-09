"""Phase 13: operator-provisioned bootstrap_tokens and enrollment_nonces tables.

Revision ID: 0011_key_enrollment_and_bootstrap
Revises: 0010_agent_runtime_and_sandbox
Create Date: 2026-12-04
"""

from alembic import op
import sqlalchemy as sa


revision = "0011_key_enrollment_and_bootstrap"
down_revision = "0010_agent_runtime_and_sandbox"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "bootstrap_tokens",
        sa.Column("token_id", sa.String(length=64), primary_key=True),
        sa.Column("controller_id", sa.String(length=120), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column(
            "retire_existing_keys",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column("issued_at", sa.BigInteger(), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("used", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("used_at", sa.BigInteger(), nullable=True),
        sa.Column("consumed_key_id", sa.String(length=64), nullable=True),
    )
    op.create_index(
        "ix_bootstrap_tokens_controller_id", "bootstrap_tokens", ["controller_id"]
    )
    op.create_index(
        "ix_bootstrap_tokens_expires_at", "bootstrap_tokens", ["expires_at"]
    )

    op.create_table(
        "enrollment_nonces",
        sa.Column("public_key_b64", sa.String(length=64), primary_key=True),
        sa.Column("nonce", sa.String(length=128), primary_key=True),
        sa.Column("timestamp", sa.BigInteger(), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
    )
    op.create_index(
        "ix_enrollment_nonces_expires_at", "enrollment_nonces", ["expires_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_enrollment_nonces_expires_at", table_name="enrollment_nonces")
    op.drop_table("enrollment_nonces")
    op.drop_index("ix_bootstrap_tokens_expires_at", table_name="bootstrap_tokens")
    op.drop_index("ix_bootstrap_tokens_controller_id", table_name="bootstrap_tokens")
    op.drop_table("bootstrap_tokens")
