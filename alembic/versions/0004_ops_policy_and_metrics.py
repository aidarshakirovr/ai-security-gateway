"""Add audit security counters, policy version audit metadata, and policy drafts.

Revision ID: 0004_ops_policy_and_metrics
Revises: 0003_tool_proposals
Create Date: 2026-12-27
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_ops_policy_and_metrics"
down_revision: str | None = "0003_tool_proposals"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "audit_events",
        sa.Column("secret_matches_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "audit_events",
        sa.Column("pii_masked_count", sa.Integer(), nullable=False, server_default="0"),
    )

    op.add_column(
        "policy_versions",
        sa.Column("base_version", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "policy_versions",
        sa.Column("restored_from", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "policy_versions",
        sa.Column("diff_json", sa.Text(), nullable=False, server_default="[]"),
    )
    op.add_column(
        "policy_versions",
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )

    op.create_table(
        "policy_drafts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("base_version", sa.String(length=32), nullable=False),
        sa.Column("author", sa.String(length=128), nullable=False),
        sa.Column("comment", sa.String(length=256), nullable=False, server_default=""),
        sa.Column("content_yaml", sa.Text(), nullable=False),
        sa.Column("updated_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    op.drop_table("policy_drafts")
    op.drop_column("policy_versions", "is_active")
    op.drop_column("policy_versions", "diff_json")
    op.drop_column("policy_versions", "restored_from")
    op.drop_column("policy_versions", "base_version")
    op.drop_column("audit_events", "pii_masked_count")
    op.drop_column("audit_events", "secret_matches_count")
