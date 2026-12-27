"""Create tool_proposals table for MCP action confirmation workflow.

Revision ID: 0003_tool_proposals
Revises: 0002_audit_roles
Create Date: 2026-12-27
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_tool_proposals"
down_revision: str | None = "0002_audit_roles"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "tool_proposals",
        sa.Column("proposal_id", sa.String(length=80), primary_key=True),
        sa.Column("user_subject", sa.String(length=128), nullable=False),
        sa.Column("user_alias", sa.String(length=128), nullable=False),
        sa.Column("tool_name", sa.String(length=64), nullable=False),
        sa.Column("sanitized_arguments_json", sa.Text(), nullable=True),
        sa.Column("arguments_hash", sa.String(length=64), nullable=False),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("idempotency_key", sa.String(length=80), nullable=False, unique=True),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("result_reference", sa.String(length=64), nullable=True),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at_utc", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_tool_proposals_user_subject", "tool_proposals", ["user_subject"])
    op.create_index("ix_tool_proposals_status", "tool_proposals", ["status"])
    op.create_index("ix_tool_proposals_expires_at_utc", "tool_proposals", ["expires_at_utc"])


def downgrade() -> None:
    op.drop_index("ix_tool_proposals_expires_at_utc", table_name="tool_proposals")
    op.drop_index("ix_tool_proposals_status", table_name="tool_proposals")
    op.drop_index("ix_tool_proposals_user_subject", table_name="tool_proposals")
    op.drop_table("tool_proposals")
