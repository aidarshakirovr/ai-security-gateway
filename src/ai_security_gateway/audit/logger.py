"""Allow-listed structured audit event recorder (in-memory and PostgreSQL append-only)."""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_security_gateway.db.models import AuditEventRow

logger = logging.getLogger("ai_security_gateway.audit")

ALLOWED_AUDIT_FIELDS: frozenset[str] = frozenset(
    {
        "timestamp_utc",
        "request_id",
        "user_alias",
        "model_alias",
        "stage",
        "decision",
        "reason_code",
        "policy_version",
        "duration_ms",
    }
)

ALLOWED_STAGES: frozenset[str] = frozenset(
    {
        "auth",
        "policy",
        "quota",
        "input_security",
        "model_call",
        "model",
        "output_security",
        "output",
        "audit",
        "mcp_policy",
        "mcp_schema",
        "mcp_object_authz",
        "mcp_proposal",
        "mcp_confirm",
        "mcp_call",
        "mcp_output_security",
    }
)

ALLOWED_DECISIONS: frozenset[str] = frozenset({"started", "allow", "deny", "error"})
_REASON_CODE_RE = re.compile(r"^[A-Z0-9_]{1,64}$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_./:@-]{1,128}$")

DEFAULT_RETENTION_DAYS = 30


class AuditWriteError(Exception):
    """Raised when mandatory audit persistence fails."""


@dataclass(frozen=True)
class AuditEvent:
    timestamp_utc: datetime
    request_id: str
    user_alias: str
    model_alias: str
    stage: str
    decision: str
    reason_code: str
    policy_version: str
    duration_ms: int


@dataclass(frozen=True)
class IncompleteOperation:
    request_id: str
    user_alias: str
    model_alias: str
    started_at_utc: datetime
    status: str = "INCOMPLETE_AUDIT"


def _validate_and_build_event(
    *,
    request_id: str,
    user_alias: str,
    model_alias: str,
    stage: str,
    decision: str,
    reason_code: str,
    policy_version: str,
    duration_ms: int,
) -> AuditEvent:
    if stage not in ALLOWED_STAGES:
        raise ValueError(f"Disallowed audit stage: {stage!r}")
    if decision not in ALLOWED_DECISIONS:
        raise ValueError(f"Disallowed audit decision: {decision!r}")
    if not _REASON_CODE_RE.match(reason_code):
        raise ValueError("Invalid audit reason_code format")

    safe_user = user_alias if _SAFE_TOKEN_RE.match(user_alias) else "invalid-alias"
    safe_model = model_alias[:64] if _SAFE_TOKEN_RE.match(model_alias) else "invalid-model"
    safe_policy = policy_version[:32] if _SAFE_TOKEN_RE.match(policy_version) else "unknown"
    safe_req_id = request_id[:64] if _SAFE_TOKEN_RE.match(request_id) else "invalid-request-id"

    return AuditEvent(
        timestamp_utc=datetime.now(UTC),
        request_id=safe_req_id,
        user_alias=safe_user,
        model_alias=safe_model,
        stage=stage,
        decision=decision,
        reason_code=reason_code,
        policy_version=safe_policy,
        duration_ms=max(0, int(duration_ms)),
    )


def _emit_structured_log(event: AuditEvent) -> None:
    logger.info(
        "audit_event request_id=%s user=%s model=%s stage=%s "
        "decision=%s reason=%s policy=%s duration_ms=%d",
        event.request_id,
        event.user_alias,
        event.model_alias,
        event.stage,
        event.decision,
        event.reason_code,
        event.policy_version,
        event.duration_ms,
    )


def reconcile_incomplete_operations(
    events: Sequence[AuditEvent],
) -> list[IncompleteOperation]:
    """Identify started model operations lacking a terminal audit event (never auto-succeed)."""
    started: dict[str, AuditEvent] = {}
    completed: set[str] = set()

    for event in events:
        if event.stage == "model_call" and event.decision == "started":
            started[event.request_id] = event
        elif (
            event.stage in {"model_call", "model", "output_security"}
            and event.decision in {"allow", "deny", "error"}
        ):
            completed.add(event.request_id)

    incomplete: list[IncompleteOperation] = []
    for req_id, start_event in started.items():
        if req_id not in completed:
            incomplete.append(
                IncompleteOperation(
                    request_id=req_id,
                    user_alias=start_event.user_alias,
                    model_alias=start_event.model_alias,
                    started_at_utc=start_event.timestamp_utc,
                )
            )
    return incomplete


class AuditStore(Protocol):
    async def record(
        self,
        *,
        request_id: str,
        user_alias: str,
        model_alias: str,
        stage: str,
        decision: str,
        reason_code: str,
        policy_version: str,
        duration_ms: int = 0,
    ) -> AuditEvent:
        ...

    async def list_events(self, *, limit: int = 200) -> list[AuditEvent]:
        ...


class AuditRecorder:
    """In-memory allow-listed audit recorder for unit tests and simulator runs."""

    def __init__(self) -> None:
        self._events: list[AuditEvent] = []

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        return tuple(self._events)

    def clear(self) -> None:
        self._events.clear()

    async def record(
        self,
        *,
        request_id: str,
        user_alias: str,
        model_alias: str,
        stage: str,
        decision: str,
        reason_code: str,
        policy_version: str,
        duration_ms: int = 0,
    ) -> AuditEvent:
        event = _validate_and_build_event(
            request_id=request_id,
            user_alias=user_alias,
            model_alias=model_alias,
            stage=stage,
            decision=decision,
            reason_code=reason_code,
            policy_version=policy_version,
            duration_ms=duration_ms,
        )
        self._events.append(event)
        _emit_structured_log(event)
        return event

    async def list_events(self, *, limit: int = 200) -> list[AuditEvent]:
        return list(self._events[-limit:])


class PostgresAuditRecorder:
    """Append-only PostgreSQL audit writer (INSERT only on audit_events)."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def record(
        self,
        *,
        request_id: str,
        user_alias: str,
        model_alias: str,
        stage: str,
        decision: str,
        reason_code: str,
        policy_version: str,
        duration_ms: int = 0,
    ) -> AuditEvent:
        event = _validate_and_build_event(
            request_id=request_id,
            user_alias=user_alias,
            model_alias=model_alias,
            stage=stage,
            decision=decision,
            reason_code=reason_code,
            policy_version=policy_version,
            duration_ms=duration_ms,
        )
        try:
            async with self._session_factory() as session:
                row = AuditEventRow(
                    timestamp_utc=event.timestamp_utc,
                    request_id=event.request_id,
                    user_alias=event.user_alias,
                    model_alias=event.model_alias,
                    stage=event.stage,
                    decision=event.decision,
                    reason_code=event.reason_code,
                    policy_version=event.policy_version,
                    duration_ms=event.duration_ms,
                )
                session.add(row)
                await session.commit()
        except Exception as exc:
            raise AuditWriteError("Failed to persist audit event to PostgreSQL") from exc

        _emit_structured_log(event)
        return event

    async def list_events(self, *, limit: int = 200) -> list[AuditEvent]:
        async with self._session_factory() as session:
            stmt = select(AuditEventRow).order_by(AuditEventRow.id.desc()).limit(limit)
            rows = (await session.execute(stmt)).scalars().all()
        return [
            AuditEvent(
                timestamp_utc=row.timestamp_utc,
                request_id=row.request_id,
                user_alias=row.user_alias,
                model_alias=row.model_alias,
                stage=row.stage,
                decision=row.decision,
                reason_code=row.reason_code,
                policy_version=row.policy_version,
                duration_ms=row.duration_ms,
            )
            for row in reversed(rows)
        ]

    async def purge_older_than(self, *, retention_days: int = DEFAULT_RETENTION_DAYS) -> int:
        """Delete audit events older than retention_days (run only under retention role)."""
        cutoff = datetime.now(UTC) - timedelta(days=retention_days)
        async with self._session_factory() as session:
            res = await session.execute(
                delete(AuditEventRow).where(AuditEventRow.timestamp_utc < cutoff)
            )
            await session.commit()
            return int(getattr(res, "rowcount", 0) or 0)
