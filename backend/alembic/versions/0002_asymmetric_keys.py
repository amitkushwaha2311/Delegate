"""Add asymmetric public keys table and delegation key_id reference.

Revision ID: 0002_asymmetric_keys
Revises: 0001_initial_schema
Create Date: 2026-12-03

"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0002_asymmetric_keys"
down_revision: Union[str, Sequence[str], None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "keys",
        sa.Column("key_id", sa.String(length=64), nullable=False),
        sa.Column("owner_type", sa.String(length=20), nullable=False),
        sa.Column("owner_id", sa.String(length=120), nullable=False),
        sa.Column("algorithm", sa.String(length=32), nullable=False),
        sa.Column("public_key_b64", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.Column("rotated_at", sa.BigInteger(), nullable=True),
        sa.Column("expires_at", sa.BigInteger(), nullable=True),
        sa.PrimaryKeyConstraint("key_id"),
    )
    op.create_index("ix_keys_owner_id", "keys", ["owner_id"], unique=False)
    op.create_index("ix_keys_status", "keys", ["status"], unique=False)
    op.create_index(
        "ix_keys_owner_status",
        "keys",
        ["owner_type", "owner_id", "status"],
        unique=False,
    )

    with op.batch_alter_table("delegations") as batch_op:
        batch_op.add_column(
            sa.Column(
                "key_id",
                sa.String(length=64),
                nullable=False,
                server_default="",
            )
        )
        batch_op.create_index("ix_delegations_key_id", ["key_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_delegations_key_id",
            "keys",
            ["key_id"],
            ["key_id"],
            ondelete="RESTRICT",
        )


def downgrade() -> None:
    with op.batch_alter_table("delegations") as batch_op:
        batch_op.drop_constraint("fk_delegations_key_id", type_="foreignkey")
        batch_op.drop_index("ix_delegations_key_id")
        batch_op.drop_column("key_id")

    op.drop_index("ix_keys_owner_status", table_name="keys")
    op.drop_index("ix_keys_status", table_name="keys")
    op.drop_index("ix_keys_owner_id", table_name="keys")
    op.drop_table("keys")

