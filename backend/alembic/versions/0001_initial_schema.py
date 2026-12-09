"""Initial DELEGATE-X persistence schema.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-03

"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0001_initial_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "agents",
        sa.Column("agent_id", sa.String(length=80), nullable=False),
        sa.Column("controller", sa.String(length=120), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("agent_id"),
    )
    op.create_index("ix_agents_controller", "agents", ["controller"], unique=False)

    op.create_table(
        "delegations",
        sa.Column("delegation_id", sa.String(length=64), nullable=False),
        sa.Column("issuer", sa.String(length=80), nullable=False),
        sa.Column("subject", sa.String(length=80), nullable=False),
        sa.Column("capabilities_json", sa.Text(), nullable=False),
        sa.Column("issued_at", sa.BigInteger(), nullable=False),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("parent_id", sa.String(length=64), nullable=True),
        sa.Column("signature", sa.String(length=128), nullable=False),
        sa.CheckConstraint(
            "issuer <> subject", name="ck_delegations_no_self_delegation"
        ),
        sa.CheckConstraint(
            "expires_at > issued_at", name="ck_delegations_valid_expiry"
        ),
        sa.ForeignKeyConstraint(["issuer"], ["agents.agent_id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["subject"], ["agents.agent_id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["parent_id"], ["delegations.delegation_id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("delegation_id"),
    )
    op.create_index("ix_delegations_issuer", "delegations", ["issuer"], unique=False)
    op.create_index("ix_delegations_subject", "delegations", ["subject"], unique=False)
    op.create_index(
        "ix_delegations_expires_at", "delegations", ["expires_at"], unique=False
    )
    op.create_index(
        "ix_delegations_parent_id", "delegations", ["parent_id"], unique=False
    )
    op.create_index(
        "ix_delegations_issuer_subject",
        "delegations",
        ["issuer", "subject"],
        unique=False,
    )

    op.create_table(
        "revocations",
        sa.Column("delegation_id", sa.String(length=64), nullable=False),
        sa.Column("revoker", sa.String(length=120), nullable=False),
        sa.Column("revoked_at", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(
            ["delegation_id"], ["delegations.delegation_id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("delegation_id"),
    )
    op.create_index(
        "ix_revocations_revoked_at", "revocations", ["revoked_at"], unique=False
    )

    op.create_table(
        "audit_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("at", sa.BigInteger(), nullable=False),
        sa.Column("event", sa.String(length=64), nullable=False),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_events_at", "audit_events", ["at"], unique=False)
    op.create_index("ix_audit_events_event", "audit_events", ["event"], unique=False)
    op.create_index(
        "ix_audit_events_at_event", "audit_events", ["at", "event"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_audit_events_at_event", table_name="audit_events")
    op.drop_index("ix_audit_events_event", table_name="audit_events")
    op.drop_index("ix_audit_events_at", table_name="audit_events")
    op.drop_table("audit_events")

    op.drop_index("ix_revocations_revoked_at", table_name="revocations")
    op.drop_table("revocations")

    op.drop_index("ix_delegations_issuer_subject", table_name="delegations")
    op.drop_index("ix_delegations_parent_id", table_name="delegations")
    op.drop_index("ix_delegations_expires_at", table_name="delegations")
    op.drop_index("ix_delegations_subject", table_name="delegations")
    op.drop_index("ix_delegations_issuer", table_name="delegations")
    op.drop_table("delegations")

    op.drop_index("ix_agents_controller", table_name="agents")
    op.drop_table("agents")

