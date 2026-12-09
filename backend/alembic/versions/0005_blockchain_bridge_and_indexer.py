"""Add blockchain bridge, identity association, and event indexer tables.

Revision ID: 0005_blockchain_bridge_and_indexer
Revises: 0004_delegation_credentials
Create Date: 2026-12-03

"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0005_blockchain_bridge_and_indexer"
down_revision: Union[str, Sequence[str], None] = "0004_delegation_credentials"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "identity_associations",
        sa.Column("association_id", sa.String(length=64), nullable=False),
        sa.Column("owner_type", sa.String(length=20), nullable=False),
        sa.Column("owner_id", sa.String(length=120), nullable=False),
        sa.Column("evm_address", sa.String(length=42), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("verification_method", sa.String(length=64), nullable=False),
        sa.Column("verified_by", sa.String(length=140), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("association_id"),
    )
    op.create_index(
        "ix_identity_associations_owner_id",
        "identity_associations",
        ["owner_id"],
        unique=False,
    )
    op.create_index(
        "ix_identity_associations_evm_address",
        "identity_associations",
        ["evm_address"],
        unique=False,
    )
    op.create_index(
        "ix_identity_associations_status",
        "identity_associations",
        ["status"],
        unique=False,
    )
    op.create_index(
        "ix_identity_assoc_owner",
        "identity_associations",
        ["owner_type", "owner_id", "status"],
        unique=False,
    )
    op.create_index(
        "ix_identity_assoc_addr_status",
        "identity_associations",
        ["evm_address", "status"],
        unique=False,
    )

    op.create_table(
        "blockchain_transactions",
        sa.Column("tx_record_id", sa.String(length=64), nullable=False),
        sa.Column("delegation_id", sa.String(length=64), nullable=False),
        sa.Column("operation", sa.String(length=32), nullable=False),
        sa.Column("idempotency_key", sa.String(length=120), nullable=False),
        sa.Column("tx_hash", sa.String(length=66), nullable=True),
        sa.Column("chain_id", sa.BigInteger(), nullable=False),
        sa.Column("contract_address", sa.String(length=42), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("block_number", sa.BigInteger(), nullable=True),
        sa.Column("block_hash", sa.String(length=66), nullable=True),
        sa.Column("confirmations", sa.Integer(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(
            ["delegation_id"], ["delegations.delegation_id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("tx_record_id"),
        sa.UniqueConstraint("idempotency_key"),
        sa.UniqueConstraint("tx_hash"),
    )
    op.create_index(
        "ix_blockchain_transactions_delegation_id",
        "blockchain_transactions",
        ["delegation_id"],
        unique=False,
    )
    op.create_index(
        "ix_blockchain_transactions_idempotency_key",
        "blockchain_transactions",
        ["idempotency_key"],
        unique=True,
    )
    op.create_index(
        "ix_blockchain_transactions_tx_hash",
        "blockchain_transactions",
        ["tx_hash"],
        unique=True,
    )
    op.create_index(
        "ix_blockchain_transactions_status",
        "blockchain_transactions",
        ["status"],
        unique=False,
    )

    op.create_table(
        "indexed_events",
        sa.Column("event_id", sa.String(length=96), nullable=False),
        sa.Column("event_name", sa.String(length=64), nullable=False),
        sa.Column("delegation_id_hash", sa.String(length=66), nullable=False),
        sa.Column("delegation_id", sa.String(length=64), nullable=True),
        sa.Column("block_number", sa.BigInteger(), nullable=False),
        sa.Column("block_hash", sa.String(length=66), nullable=False),
        sa.Column("tx_hash", sa.String(length=66), nullable=False),
        sa.Column("tx_index", sa.Integer(), nullable=False),
        sa.Column("log_index", sa.Integer(), nullable=False),
        sa.Column("confirmed", sa.Boolean(), nullable=False),
        sa.Column("reorged", sa.Boolean(), nullable=False),
        sa.Column("verified_against_local", sa.Boolean(), nullable=False),
        sa.Column("payload_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("event_id"),
        sa.UniqueConstraint("tx_hash", "log_index", name="uq_indexed_events_tx_log"),
    )
    op.create_index(
        "ix_indexed_events_event_name", "indexed_events", ["event_name"], unique=False
    )
    op.create_index(
        "ix_indexed_events_delegation_id_hash",
        "indexed_events",
        ["delegation_id_hash"],
        unique=False,
    )
    op.create_index(
        "ix_indexed_events_delegation_id",
        "indexed_events",
        ["delegation_id"],
        unique=False,
    )
    op.create_index(
        "ix_indexed_events_block_number",
        "indexed_events",
        ["block_number"],
        unique=False,
    )
    op.create_index(
        "ix_indexed_events_block_hash",
        "indexed_events",
        ["block_hash"],
        unique=False,
    )
    op.create_index(
        "ix_indexed_events_tx_hash", "indexed_events", ["tx_hash"], unique=False
    )
    op.create_index(
        "ix_indexed_events_confirmed", "indexed_events", ["confirmed"], unique=False
    )
    op.create_index(
        "ix_indexed_events_reorged", "indexed_events", ["reorged"], unique=False
    )

    op.create_table(
        "indexer_checkpoints",
        sa.Column("chain_id", sa.BigInteger(), nullable=False),
        sa.Column("contract_address", sa.String(length=42), nullable=False),
        sa.Column("last_processed_block", sa.BigInteger(), nullable=False),
        sa.Column("last_block_hash", sa.String(length=66), nullable=False),
        sa.Column("updated_at", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("chain_id", "contract_address"),
    )


def downgrade() -> None:
    op.drop_table("indexer_checkpoints")
    op.drop_table("indexed_events")
    op.drop_table("blockchain_transactions")
    op.drop_table("identity_associations")
