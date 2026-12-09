"""Phase 11: deterministic policy engine and human-in-the-loop approval tables.

Revision ID: 0008_policy_engine_and_hitl
Revises: 0007_phase10_2_nonce_and_reorg
Create Date: 2026-12-03

"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0008_policy_engine_and_hitl"
down_revision: Union[str, Sequence[str], None] = "0007_phase10_2_nonce_and_reorg"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "policies",
        sa.Column("policy_row_id", sa.String(length=64), nullable=False),
        sa.Column("policy_id", sa.String(length=64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("controller", sa.String(length=120), nullable=False),
        sa.Column("subject_agents_json", sa.JSON(), nullable=False),
        sa.Column("allowed_capabilities_json", sa.JSON(), nullable=False),
        sa.Column("denied_capabilities_json", sa.JSON(), nullable=False),
        sa.Column("resource_constraints_json", sa.JSON(), nullable=False),
        sa.Column("action_constraints_json", sa.JSON(), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("require_human_approval", sa.Boolean(), nullable=False),
        sa.Column("allow_agent_self_approval", sa.Boolean(), nullable=False),
        sa.Column("valid_from", sa.BigInteger(), nullable=False),
        sa.Column("valid_until", sa.BigInteger(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("policy_row_id"),
        sa.UniqueConstraint("policy_id", "version", name="uq_policies_id_version"),
    )
    op.create_index("ix_policies_policy_id", "policies", ["policy_id"], unique=False)
    op.create_index("ix_policies_controller", "policies", ["controller"], unique=False)
    op.create_index(
        "ix_policies_controller_enabled",
        "policies",
        ["controller", "enabled"],
        unique=False,
    )

    op.create_table(
        "approval_requests",
        sa.Column("approval_id", sa.String(length=64), nullable=False),
        sa.Column("controller", sa.String(length=120), nullable=False),
        sa.Column("agent_id", sa.String(length=80), nullable=False),
        sa.Column("delegation_id", sa.String(length=64), nullable=False),
        sa.Column("policy_id", sa.String(length=64), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("capability", sa.String(length=120), nullable=False),
        sa.Column("resource", sa.String(length=256), nullable=False),
        sa.Column("action", sa.String(length=120), nullable=False),
        sa.Column("params_hash", sa.String(length=64), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("used", sa.Boolean(), nullable=False),
        sa.Column("used_at", sa.BigInteger(), nullable=True),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(["agent_id"], ["agents.agent_id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["delegation_id"], ["delegations.delegation_id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("approval_id"),
    )
    op.create_index(
        "ix_approval_requests_controller",
        "approval_requests",
        ["controller"],
        unique=False,
    )
    op.create_index(
        "ix_approval_requests_agent_id",
        "approval_requests",
        ["agent_id"],
        unique=False,
    )
    op.create_index(
        "ix_approval_requests_delegation_id",
        "approval_requests",
        ["delegation_id"],
        unique=False,
    )
    op.create_index(
        "ix_approval_requests_status", "approval_requests", ["status"], unique=False
    )
    op.create_index(
        "ix_approval_requests_expires_at",
        "approval_requests",
        ["expires_at"],
        unique=False,
    )

    op.create_table(
        "approval_decisions",
        sa.Column("decision_id", sa.String(length=64), nullable=False),
        sa.Column("approval_id", sa.String(length=64), nullable=False),
        sa.Column("decider_type", sa.String(length=20), nullable=False),
        sa.Column("decider_id", sa.String(length=120), nullable=False),
        sa.Column("decision", sa.String(length=20), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("decided_at", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(
            ["approval_id"], ["approval_requests.approval_id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("decision_id"),
    )
    op.create_index(
        "ix_approval_decisions_approval_id",
        "approval_decisions",
        ["approval_id"],
        unique=False,
    )
    op.create_index(
        "ix_approval_decisions_decided_at",
        "approval_decisions",
        ["decided_at"],
        unique=False,
    )

    op.create_table(
        "policy_evaluations",
        sa.Column("evaluation_id", sa.String(length=64), nullable=False),
        sa.Column("agent_id", sa.String(length=80), nullable=False),
        sa.Column("delegation_id", sa.String(length=64), nullable=False),
        sa.Column("capability", sa.String(length=120), nullable=False),
        sa.Column("resource", sa.String(length=256), nullable=False),
        sa.Column("action", sa.String(length=120), nullable=False),
        sa.Column("params_hash", sa.String(length=64), nullable=False),
        sa.Column("policy_id", sa.String(length=64), nullable=True),
        sa.Column("policy_version", sa.Integer(), nullable=True),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("decision", sa.String(length=24), nullable=False),
        sa.Column("reason_code", sa.String(length=64), nullable=False),
        sa.Column("approval_id", sa.String(length=64), nullable=True),
        sa.Column("evidence_json", sa.JSON(), nullable=False),
        sa.Column("evaluated_at", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("evaluation_id"),
    )
    op.create_index(
        "ix_policy_evaluations_agent_id",
        "policy_evaluations",
        ["agent_id"],
        unique=False,
    )
    op.create_index(
        "ix_policy_evaluations_delegation_id",
        "policy_evaluations",
        ["delegation_id"],
        unique=False,
    )
    op.create_index(
        "ix_policy_evaluations_decision",
        "policy_evaluations",
        ["decision"],
        unique=False,
    )
    op.create_index(
        "ix_policy_evaluations_evaluated_at",
        "policy_evaluations",
        ["evaluated_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("policy_evaluations")
    op.drop_table("approval_decisions")
    op.drop_table("approval_requests")
    op.drop_table("policies")
