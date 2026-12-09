"""Add auth_challenges and request_nonces tables for Phase 6 authentication.

Revision ID: 0003_auth_challenges_and_nonces
Revises: 0002_asymmetric_keys
Create Date: 2026-12-03

"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0003_auth_challenges_and_nonces"
down_revision: Union[str, Sequence[str], None] = "0002_asymmetric_keys"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "auth_challenges",
        sa.Column("challenge_id", sa.String(length=64), nullable=False),
        sa.Column("owner_type", sa.String(length=20), nullable=False),
        sa.Column("owner_id", sa.String(length=120), nullable=False),
        sa.Column("key_id", sa.String(length=64), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("issued_at", sa.BigInteger(), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("used", sa.Boolean(), nullable=False),
        sa.Column("used_at", sa.BigInteger(), nullable=True),
        sa.ForeignKeyConstraint(["key_id"], ["keys.key_id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("challenge_id"),
        sa.UniqueConstraint("nonce"),
    )
    op.create_index(
        "ix_auth_challenges_owner_id", "auth_challenges", ["owner_id"], unique=False
    )
    op.create_index(
        "ix_auth_challenges_key_id", "auth_challenges", ["key_id"], unique=False
    )
    op.create_index(
        "ix_auth_challenges_expires_at", "auth_challenges", ["expires_at"], unique=False
    )

    op.create_table(
        "request_nonces",
        sa.Column("key_id", sa.String(length=64), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("timestamp", sa.BigInteger(), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(["key_id"], ["keys.key_id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("key_id", "nonce"),
    )
    op.create_index(
        "ix_request_nonces_expires_at", "request_nonces", ["expires_at"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_request_nonces_expires_at", table_name="request_nonces")
    op.drop_table("request_nonces")

    op.drop_index("ix_auth_challenges_expires_at", table_name="auth_challenges")
    op.drop_index("ix_auth_challenges_key_id", table_name="auth_challenges")
    op.drop_index("ix_auth_challenges_owner_id", table_name="auth_challenges")
    op.drop_table("auth_challenges")

