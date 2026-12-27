"""Allow-listed structured audit event recorder (no request/response bodies or secrets)."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime

logger = logging.getLogger("ai_security_gateway.audit")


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


class AuditRecorder:
    """Records allow-listed audit events in memory and structured logs."""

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
        event = AuditEvent(
            timestamp_utc=datetime.now(UTC),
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
        return event
