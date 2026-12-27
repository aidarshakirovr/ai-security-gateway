"""Exact 6-KPI security metrics computed from allow-listed audit events.

Unit definitions (Section 14):
1. chat_requests: unique request_id of chat operations.
2. policy_blocks: unique request_id denied by policy on input or output (no double count).
3. secrets_detected: sum of secret_matches_count, split into input and output.
4. pii_masked: sum of pii_masked_count, split into input and output.
5. mcp_denials: unique operation IDs (request_id) denied on MCP stages.
6. active_users: unique verified user_alias values with at least one request in period.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ai_security_gateway.audit.logger import AuditEvent

CHAT_STAGES: frozenset[str] = frozenset(
    {"policy", "quota", "input_security", "model_call", "model", "output_security", "output"}
)
BLOCK_STAGES: frozenset[str] = frozenset({"policy", "input_security", "output_security"})
OUTPUT_SECURITY_STAGES: frozenset[str] = frozenset({"output_security", "mcp_output_security"})
IGNORED_USER_ALIASES: frozenset[str] = frozenset({"", "anonymous", "unknown", "invalid-alias"})

PERIOD_DELTAS: dict[str, timedelta | None] = {
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
    "all": None,
}


@dataclass(frozen=True)
class OverviewMetrics:
    period: str
    from_utc: datetime | None
    to_utc: datetime
    chat_requests: int
    policy_blocks: int
    secrets_input: int
    secrets_output: int
    pii_masked_input: int
    pii_masked_output: int
    mcp_denials: int
    active_users: int

    @property
    def secrets_total(self) -> int:
        return self.secrets_input + self.secrets_output

    @property
    def pii_masked_total(self) -> int:
        return self.pii_masked_input + self.pii_masked_output

    def to_dict(self) -> dict[str, object]:
        return {
            "period": self.period,
            "from_utc": self.from_utc.isoformat() if self.from_utc is not None else None,
            "to_utc": self.to_utc.isoformat(),
            "chat_requests": self.chat_requests,
            "policy_blocks": self.policy_blocks,
            "secrets_total": self.secrets_total,
            "secrets_input": self.secrets_input,
            "secrets_output": self.secrets_output,
            "pii_masked_total": self.pii_masked_total,
            "pii_masked_input": self.pii_masked_input,
            "pii_masked_output": self.pii_masked_output,
            "mcp_denials": self.mcp_denials,
            "active_users": self.active_users,
        }


def resolve_period_window(
    period: str,
    *,
    now_utc: datetime | None = None,
) -> tuple[str, datetime | None, datetime]:
    normalized = period if period in PERIOD_DELTAS else "24h"
    now = now_utc if now_utc is not None else datetime.now(UTC)
    delta = PERIOD_DELTAS[normalized]
    return normalized, (now - delta if delta is not None else None), now


def compute_overview_from_events(
    events: Sequence[AuditEvent],
    *,
    period: str = "24h",
    from_utc: datetime | None = None,
    to_utc: datetime | None = None,
) -> OverviewMetrics:
    """Compute exact 6 KPIs from in-memory AuditEvent records."""
    now = to_utc or datetime.now(UTC)
    if from_utc is None and period in PERIOD_DELTAS:
        norm_period, resolved_from, resolved_to = resolve_period_window(period, now_utc=now)
    else:
        norm_period, resolved_from, resolved_to = period, from_utc, now

    filtered = [
        ev
        for ev in events
        if (resolved_from is None or ev.timestamp_utc >= resolved_from)
        and ev.timestamp_utc <= resolved_to
    ]

    chat_req_ids: set[str] = set()
    blocked_req_ids: set[str] = set()
    mcp_denied_op_ids: set[str] = set()
    active_user_set: set[str] = set()
    secrets_in = 0
    secrets_out = 0
    pii_in = 0
    pii_out = 0

    for ev in filtered:
        if ev.stage in CHAT_STAGES:
            chat_req_ids.add(ev.request_id)
        if ev.decision == "deny" and ev.stage in BLOCK_STAGES:
            blocked_req_ids.add(ev.request_id)
        if ev.stage == "input_security":
            secrets_in += ev.secret_matches_count
            pii_in += ev.pii_masked_count
        elif ev.stage in OUTPUT_SECURITY_STAGES:
            secrets_out += ev.secret_matches_count
            pii_out += ev.pii_masked_count
        if ev.stage.startswith("mcp_") and ev.decision == "deny":
            mcp_denied_op_ids.add(ev.request_id)
        if (
            ev.stage != "policy_admin"
            and ev.user_alias not in IGNORED_USER_ALIASES
            and (ev.stage in CHAT_STAGES or ev.stage.startswith("mcp_"))
        ):
            active_user_set.add(ev.user_alias)

    return OverviewMetrics(
        period=norm_period,
        from_utc=resolved_from,
        to_utc=resolved_to,
        chat_requests=len(chat_req_ids),
        policy_blocks=len(blocked_req_ids),
        secrets_input=secrets_in,
        secrets_output=secrets_out,
        pii_masked_input=pii_in,
        pii_masked_output=pii_out,
        mcp_denials=len(mcp_denied_op_ids),
        active_users=len(active_user_set),
    )


OVERVIEW_SQL = """
SELECT
    COUNT(DISTINCT CASE
        WHEN stage IN (
            'policy','quota','input_security','model_call','model','output_security','output'
        )
        THEN request_id END) AS chat_requests,
    COUNT(DISTINCT CASE
        WHEN decision = 'deny' AND stage IN ('policy','input_security','output_security')
        THEN request_id END) AS policy_blocks,
    COALESCE(SUM(CASE WHEN stage = 'input_security' THEN secret_matches_count ELSE 0 END), 0)
        AS secrets_input,
    COALESCE(SUM(CASE WHEN stage IN ('output_security','mcp_output_security')
        THEN secret_matches_count ELSE 0 END), 0)
        AS secrets_output,
    COALESCE(SUM(CASE WHEN stage = 'input_security' THEN pii_masked_count ELSE 0 END), 0)
        AS pii_masked_input,
    COALESCE(SUM(CASE WHEN stage IN ('output_security','mcp_output_security')
        THEN pii_masked_count ELSE 0 END), 0)
        AS pii_masked_output,
    COUNT(DISTINCT CASE
        WHEN stage LIKE 'mcp_%' AND decision = 'deny'
        THEN request_id END) AS mcp_denials,
    COUNT(DISTINCT CASE
        WHEN stage <> 'policy_admin'
         AND user_alias NOT IN ('', 'anonymous', 'unknown', 'invalid-alias')
         AND (stage IN (
            'policy','quota','input_security','model_call','model','output_security','output'
         )
              OR stage LIKE 'mcp_%')
        THEN user_alias END) AS active_users
FROM audit_events
WHERE (CAST(:from_utc AS TIMESTAMPTZ) IS NULL OR timestamp_utc >= CAST(:from_utc AS TIMESTAMPTZ))
  AND timestamp_utc <= CAST(:to_utc AS TIMESTAMPTZ)
"""


async def compute_overview_from_postgres(
    session: AsyncSession,
    *,
    period: str = "24h",
    from_utc: datetime | None = None,
    to_utc: datetime | None = None,
) -> OverviewMetrics:
    """Compute exact 6 KPIs directly via SQL aggregation in PostgreSQL."""
    now = to_utc or datetime.now(UTC)
    if from_utc is None and period in PERIOD_DELTAS:
        norm_period, resolved_from, resolved_to = resolve_period_window(period, now_utc=now)
    else:
        norm_period, resolved_from, resolved_to = period, from_utc, now

    row = (
        await session.execute(
            text(OVERVIEW_SQL),
            {"from_utc": resolved_from, "to_utc": resolved_to},
        )
    ).mappings().one()

    return OverviewMetrics(
        period=norm_period,
        from_utc=resolved_from,
        to_utc=resolved_to,
        chat_requests=int(row["chat_requests"] or 0),
        policy_blocks=int(row["policy_blocks"] or 0),
        secrets_input=int(row["secrets_input"] or 0),
        secrets_output=int(row["secrets_output"] or 0),
        pii_masked_input=int(row["pii_masked_input"] or 0),
        pii_masked_output=int(row["pii_masked_output"] or 0),
        mcp_denials=int(row["mcp_denials"] or 0),
        active_users=int(row["active_users"] or 0),
    )
