"""SQLAlchemy ORM models for quotas, audit events, policy versions, and proposals."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Integer, PrimaryKeyConstraint, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class QuotaBucket(Base):
    """Atomic per-minute request counter per verified user and model alias."""

    __tablename__ = "quota_buckets"
    __table_args__ = (
        PrimaryKeyConstraint("user_subject", "model_alias", "window_start_epoch"),
    )

    user_subject: Mapped[str] = mapped_column(String(128), nullable=False)
    model_alias: Mapped[str] = mapped_column(String(64), nullable=False)
    window_start_epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    request_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class AuditEventRow(Base):
    """Structured allow-listed audit log table (no dialog text or secrets)."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    user_alias: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    model_alias: Mapped[str] = mapped_column(String(64), nullable=False)
    stage: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    decision: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    reason_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    secret_matches_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    pii_masked_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class PolicyVersionRow(Base):
    """Versioned policy snapshots for admin management and rollback."""

    __tablename__ = "policy_versions"

    version: Mapped[str] = mapped_column(String(32), primary_key=True)
    base_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    restored_from: Mapped[str | None] = mapped_column(String(32), nullable=True)
    author: Mapped[str] = mapped_column(String(128), nullable=False)
    comment: Mapped[str] = mapped_column(String(256), nullable=False)
    diff_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    content_yaml: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class PolicyDraftRow(Base):
    """Unpublished admin policy draft."""

    __tablename__ = "policy_drafts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    base_version: Mapped[str] = mapped_column(String(32), nullable=False)
    author: Mapped[str] = mapped_column(String(128), nullable=False)
    comment: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    content_yaml: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class ToolProposalRow(Base):
    """Short-lived MCP action confirmation proposal.

    Temporary sanitized_arguments_json is wiped (set to NULL) upon completion,
    cancellation, rejection, failure, or expiration.
    """

    __tablename__ = "tool_proposals"

    proposal_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    user_subject: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    user_alias: Mapped[str] = mapped_column(String(128), nullable=False)
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False)
    sanitized_arguments_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    arguments_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(80), nullable=False, unique=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    result_reference: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    expires_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )
    completed_at_utc: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
