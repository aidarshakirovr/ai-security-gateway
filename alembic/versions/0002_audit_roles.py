"""Add timestamp index on audit_events and create least-privilege audit roles.

Revision ID: 0002_audit_roles
Revises: 0001_initial
Create Date: 2026-12-27
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0002_audit_roles"
down_revision: str | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_index("ix_audit_events_timestamp_utc", "audit_events", ["timestamp_utc"])

    # Separate database roles for append-only writing, read-only auditing, and 30-day retention
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisg_audit_writer') THEN
                CREATE ROLE aisg_audit_writer NOLOGIN;
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisg_audit_reader') THEN
                CREATE ROLE aisg_audit_reader NOLOGIN;
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisg_audit_retention') THEN
                CREATE ROLE aisg_audit_retention NOLOGIN;
            END IF;
        END
        $$;
        """
    )
    op.execute("REVOKE ALL ON TABLE audit_events FROM PUBLIC;")
    op.execute("GRANT INSERT ON TABLE audit_events TO aisg_audit_writer;")
    op.execute("GRANT USAGE, SELECT ON SEQUENCE audit_events_id_seq TO aisg_audit_writer;")
    op.execute("GRANT SELECT ON TABLE audit_events TO aisg_audit_reader;")
    op.execute("GRANT SELECT, DELETE ON TABLE audit_events TO aisg_audit_retention;")


def downgrade() -> None:
    op.execute("REVOKE ALL ON TABLE audit_events FROM aisg_audit_retention;")
    op.execute("REVOKE ALL ON TABLE audit_events FROM aisg_audit_reader;")
    op.execute("REVOKE ALL ON TABLE audit_events FROM aisg_audit_writer;")
    op.execute("REVOKE ALL ON SEQUENCE audit_events_id_seq FROM aisg_audit_writer;")
    op.drop_index("ix_audit_events_timestamp_utc", table_name="audit_events")
