"""Phase 11.1: add require_credential column to policies.

Revision ID: 0009_policy_require_credential
Revises: 0008_policy_engine_and_hitl
Create Date: 2026-12-03
"""

from alembic import op
import sqlalchemy as sa


revision = "0009_policy_require_credential"
down_revision = "0008_policy_engine_and_hitl"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "policies",
        sa.Column(
            "require_credential",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )


def downgrade() -> None:
    op.drop_column("policies", "require_credential")
