"""Phase 10.1 hardening: EVM identity challenges and tx sender/nonce reconciliation.

Revision ID: 0006_phase10_1_security_hardening
Revises: 0005_blockchain_bridge_and_indexer
Create Date: 2026-12-03

"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0006_phase10_1_security_hardening"
down_revision: Union[str, Sequence[str], None] = "0005_blockchain_bridge_and_indexer"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("blockchain_transactions") as batch_op:
        batch_op.add_column(
            sa.Column("sender_address", sa.String(length=42), nullable=True)
        )
        batch_op.add_column(sa.Column("evm_nonce", sa.Integer(), nullable=True))

    op.create_table(
        "evm_identity_challenges",
        sa.Column("challenge_id", sa.String(length=64), nullable=False),
        sa.Column("owner_type", sa.String(length=20), nullable=False),
        sa.Column("owner_id", sa.String(length=120), nullable=False),
        sa.Column("evm_address", sa.String(length=42), nullable=False),
        sa.Column("chain_id", sa.BigInteger(), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("issued_at", sa.BigInteger(), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("used", sa.Boolean(), nullable=False),
        sa.Column("used_at", sa.BigInteger(), nullable=True),
        sa.PrimaryKeyConstraint("challenge_id"),
        sa.UniqueConstraint("nonce"),
    )
    op.create_index(
        "ix_evm_identity_challenges_owner_id",
        "evm_identity_challenges",
        ["owner_id"],
        unique=False,
    )
    op.create_index(
        "ix_evm_identity_challenges_evm_address",
        "evm_identity_challenges",
        ["evm_address"],
        unique=False,
    )
    op.create_index(
        "ix_evm_identity_challenges_expires_at",
        "evm_identity_challenges",
        ["expires_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_evm_identity_challenges_expires_at", table_name="evm_identity_challenges"
    )
    op.drop_index(
        "ix_evm_identity_challenges_evm_address", table_name="evm_identity_challenges"
    )
    op.drop_index(
        "ix_evm_identity_challenges_owner_id", table_name="evm_identity_challenges"
    )
    op.drop_table("evm_identity_challenges")

    with op.batch_alter_table("blockchain_transactions") as batch_op:
        batch_op.drop_column("evm_nonce")
        batch_op.drop_column("sender_address")
