"""Phase 10.2: atomic EVM nonce reservations and canonical indexed_blocks tracking.

Revision ID: 0007_phase10_2_nonce_and_reorg
Revises: 0006_phase10_1_security_hardening
Create Date: 2026-12-03

"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0007_phase10_2_nonce_and_reorg"
down_revision: Union[str, Sequence[str], None] = "0006_phase10_1_security_hardening"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("blockchain_transactions") as batch_op:
        batch_op.create_unique_constraint(
            "uq_btx_chain_sender_nonce",
            ["chain_id", "sender_address", "evm_nonce"],
        )

    op.create_table(
        "evm_nonce_reservations",
        sa.Column("chain_id", sa.BigInteger(), nullable=False),
        sa.Column("sender_address", sa.String(length=42), nullable=False),
        sa.Column("next_nonce", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("chain_id", "sender_address"),
    )

    op.create_table(
        "indexed_blocks",
        sa.Column("chain_id", sa.BigInteger(), nullable=False),
        sa.Column("contract_address", sa.String(length=42), nullable=False),
        sa.Column("block_number", sa.BigInteger(), nullable=False),
        sa.Column("block_hash", sa.String(length=66), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("chain_id", "contract_address", "block_number"),
    )
    op.create_index(
        "ix_indexed_blocks_block_hash",
        "indexed_blocks",
        ["block_hash"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_indexed_blocks_block_hash", table_name="indexed_blocks")
    op.drop_table("indexed_blocks")
    op.drop_table("evm_nonce_reservations")

    with op.batch_alter_table("blockchain_transactions") as batch_op:
        batch_op.drop_constraint("uq_btx_chain_sender_nonce", type_="unique")
