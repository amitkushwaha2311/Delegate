"""Add credentials table for W3C VCDM 2.0 / UCAN-aligned delegation credentials.

Revision ID: 0004_delegation_credentials
Revises: 0003_auth_challenges_and_nonces
Create Date: 2026-12-03

"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0004_delegation_credentials"
down_revision: Union[str, Sequence[str], None] = "0003_auth_challenges_and_nonces"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "credentials",
        sa.Column("credential_id", sa.String(length=64), nullable=False),
        sa.Column("version", sa.String(length=16), nullable=False),
        sa.Column("delegation_id", sa.String(length=64), nullable=False),
        sa.Column("issuer", sa.String(length=80), nullable=False),
        sa.Column("subject", sa.String(length=80), nullable=False),
        sa.Column("parent_credential_id", sa.String(length=64), nullable=True),
        sa.Column("key_id", sa.String(length=64), nullable=False),
        sa.Column("valid_from", sa.BigInteger(), nullable=False),
        sa.Column("valid_until", sa.BigInteger(), nullable=False),
        sa.Column("credential_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(
            ["delegation_id"], ["delegations.delegation_id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["issuer"], ["agents.agent_id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["subject"], ["agents.agent_id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["parent_credential_id"], ["credentials.credential_id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["key_id"], ["keys.key_id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("credential_id"),
        sa.UniqueConstraint("delegation_id"),
    )
    op.create_index(
        "ix_credentials_delegation_id", "credentials", ["delegation_id"], unique=True
    )
    op.create_index("ix_credentials_issuer", "credentials", ["issuer"], unique=False)
    op.create_index("ix_credentials_subject", "credentials", ["subject"], unique=False)
    op.create_index(
        "ix_credentials_parent_credential_id",
        "credentials",
        ["parent_credential_id"],
        unique=False,
    )
    op.create_index("ix_credentials_key_id", "credentials", ["key_id"], unique=False)
    op.create_index(
        "ix_credentials_valid_until", "credentials", ["valid_until"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_credentials_valid_until", table_name="credentials")
    op.drop_index("ix_credentials_key_id", table_name="credentials")
    op.drop_index("ix_credentials_parent_credential_id", table_name="credentials")
    op.drop_index("ix_credentials_subject", table_name="credentials")
    op.drop_index("ix_credentials_issuer", table_name="credentials")
    op.drop_index("ix_credentials_delegation_id", table_name="credentials")
    op.drop_table("credentials")

