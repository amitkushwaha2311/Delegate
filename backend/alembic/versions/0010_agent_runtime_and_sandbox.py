"""Phase 12: AI agent runtime, tool registry, and execution evidence tables.

Revision ID: 0010_agent_runtime_and_sandbox
Revises: 0009_policy_require_credential
Create Date: 2026-12-03
"""

from alembic import op
import sqlalchemy as sa


revision = "0010_agent_runtime_and_sandbox"
down_revision = "0009_policy_require_credential"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tools",
        sa.Column("tool_row_id", sa.String(length=64), primary_key=True),
        sa.Column("tool_id", sa.String(length=64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("controller", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("input_schema_json", sa.JSON(), nullable=False),
        sa.Column("required_capability", sa.String(length=120), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("resource_constraints_json", sa.JSON(), nullable=False),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False),
        sa.Column("require_human_approval", sa.Boolean(), nullable=False),
        sa.Column("isolation_level", sa.String(length=32), nullable=False),
        sa.Column("idempotent", sa.Boolean(), nullable=False),
        sa.Column("handler_kind", sa.String(length=64), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint("tool_id", "version", name="uq_tools_id_version"),
    )
    op.create_index("ix_tools_tool_id", "tools", ["tool_id"])
    op.create_index("ix_tools_controller", "tools", ["controller"])
    op.create_index("ix_tools_controller_enabled", "tools", ["controller", "enabled"])

    op.create_table(
        "agent_executions",
        sa.Column("execution_id", sa.String(length=64), primary_key=True),
        sa.Column("controller", sa.String(length=120), nullable=False),
        sa.Column(
            "agent_id",
            sa.String(length=80),
            sa.ForeignKey("agents.agent_id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "delegation_id",
            sa.String(length=64),
            sa.ForeignKey("delegations.delegation_id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("tool_id", sa.String(length=64), nullable=False),
        sa.Column("tool_version", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(length=120), nullable=False),
        sa.Column("resource", sa.String(length=256), nullable=False),
        sa.Column("parameters_json", sa.JSON(), nullable=False),
        sa.Column("params_hash", sa.String(length=64), nullable=False),
        sa.Column("policy_evaluation_id", sa.String(length=64), nullable=True),
        sa.Column("policy_id", sa.String(length=64), nullable=True),
        sa.Column("policy_version", sa.Integer(), nullable=True),
        sa.Column("approval_id", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("output_hash", sa.String(length=64), nullable=True),
        sa.Column("sanitized_output_json", sa.JSON(), nullable=True),
        sa.Column("failure_reason", sa.Text(), nullable=True),
        sa.Column("expires_at", sa.BigInteger(), nullable=False),
        sa.Column("started_at", sa.BigInteger(), nullable=True),
        sa.Column("ended_at", sa.BigInteger(), nullable=True),
        sa.Column("created_at", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint(
            "agent_id", "idempotency_key", name="uq_executions_agent_idempotency"
        ),
    )
    op.create_index("ix_agent_executions_controller", "agent_executions", ["controller"])
    op.create_index("ix_agent_executions_agent_id", "agent_executions", ["agent_id"])
    op.create_index(
        "ix_agent_executions_delegation_id", "agent_executions", ["delegation_id"]
    )
    op.create_index("ix_agent_executions_status", "agent_executions", ["status"])
    op.create_index("ix_agent_executions_expires_at", "agent_executions", ["expires_at"])

    op.create_table(
        "execution_evidence",
        sa.Column("evidence_id", sa.String(length=64), primary_key=True),
        sa.Column(
            "execution_id",
            sa.String(length=64),
            sa.ForeignKey("agent_executions.execution_id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("agent_id", sa.String(length=80), nullable=False),
        sa.Column("delegation_id", sa.String(length=64), nullable=False),
        sa.Column("policy_id", sa.String(length=64), nullable=True),
        sa.Column("policy_version", sa.Integer(), nullable=True),
        sa.Column("tool_id", sa.String(length=64), nullable=False),
        sa.Column("tool_version", sa.Integer(), nullable=False),
        sa.Column("params_hash", sa.String(length=64), nullable=False),
        sa.Column("approval_id", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("output_hash", sa.String(length=64), nullable=True),
        sa.Column("sanitized_output_json", sa.JSON(), nullable=True),
        sa.Column("failure_reason", sa.Text(), nullable=True),
        sa.Column("started_at", sa.BigInteger(), nullable=True),
        sa.Column("ended_at", sa.BigInteger(), nullable=True),
        sa.Column("recorded_at", sa.BigInteger(), nullable=False),
    )
    op.create_index(
        "ix_execution_evidence_execution_id", "execution_evidence", ["execution_id"]
    )
    op.create_index(
        "ix_execution_evidence_agent_id", "execution_evidence", ["agent_id"]
    )
    op.create_index(
        "ix_execution_evidence_recorded_at", "execution_evidence", ["recorded_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_execution_evidence_recorded_at", table_name="execution_evidence")
    op.drop_index("ix_execution_evidence_agent_id", table_name="execution_evidence")
    op.drop_index("ix_execution_evidence_execution_id", table_name="execution_evidence")
    op.drop_table("execution_evidence")

    op.drop_index("ix_agent_executions_expires_at", table_name="agent_executions")
    op.drop_index("ix_agent_executions_status", table_name="agent_executions")
    op.drop_index("ix_agent_executions_delegation_id", table_name="agent_executions")
    op.drop_index("ix_agent_executions_agent_id", table_name="agent_executions")
    op.drop_index("ix_agent_executions_controller", table_name="agent_executions")
    op.drop_table("agent_executions")

    op.drop_index("ix_tools_controller_enabled", table_name="tools")
    op.drop_index("ix_tools_controller", table_name="tools")
    op.drop_index("ix_tools_tool_id", table_name="tools")
    op.drop_table("tools")
