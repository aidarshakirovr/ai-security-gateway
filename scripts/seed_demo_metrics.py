"""Deterministic synthetic audit event generator & 6-KPI SQL verifier (Section 14).

Populates a dedicated demo PostgreSQL database with a fixed RNG seed and verifies that
all 6 Grafana/Overview KPIs computed by Python match direct PostgreSQL SQL queries for
the exact same UTC period.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
from datetime import UTC, datetime, timedelta

from ai_security_gateway.audit.logger import AuditEvent
from ai_security_gateway.db.base import create_engine_and_sessionmaker
from ai_security_gateway.db.models import AuditEventRow
from ai_security_gateway.metrics.aggregates import (
    compute_overview_from_events,
    compute_overview_from_postgres,
)


def generate_synthetic_events(*, seed: int = 42, base_utc: datetime | None = None) -> list[AuditEvent]:
    """Generate a reproducible batch of synthetic audit events with known exact KPIs."""
    rng = random.Random(seed)
    now = base_utc or datetime(2026, 12, 27, 18, 0, 0, tzinfo=UTC)
    users = [f"demo-emp-{i:02d}" for i in range(1, 9)]
    events: list[AuditEvent] = []

    def add(
        *,
        offset_min: int,
        req_id: str,
        user: str,
        model: str,
        stage: str,
        decision: str,
        reason: str,
        dur: int,
        secrets: int = 0,
        pii: int = 0,
    ) -> None:
        events.append(
            AuditEvent(
                timestamp_utc=now - timedelta(minutes=offset_min),
                request_id=req_id,
                user_alias=user,
                model_alias=model,
                stage=stage,
                decision=decision,
                reason_code=reason,
                policy_version="1.0.0/sec-1.0.0",
                duration_ms=dur,
                secret_matches_count=secrets,
                pii_masked_count=pii,
            )
        )

    # 1. 12 clean chat requests
    for i in range(12):
        u = rng.choice(users[:6])
        rid = f"chat-clean-{seed}-{i:03d}"
        off = rng.randint(5, 120)
        add(offset_min=off, req_id=rid, user=u, model="local-chat", stage="model_call", decision="started", reason="MODEL_CALL_STARTED", dur=12)
        add(offset_min=off, req_id=rid, user=u, model="local-chat", stage="model_call", decision="allow", reason="ALLOWED", dur=rng.randint(80, 240))

    # 2. 6 chat requests with PII masked on input and/or output
    for i in range(6):
        u = rng.choice(users[:7])
        rid = f"chat-pii-{seed}-{i:03d}"
        off = rng.randint(5, 120)
        in_pii = rng.randint(1, 3)
        out_pii = rng.randint(0, 2)
        add(offset_min=off, req_id=rid, user=u, model="local-chat", stage="input_security", decision="allow", reason="PII_MASKED_INPUT", dur=9, pii=in_pii)
        add(offset_min=off, req_id=rid, user=u, model="local-chat", stage="model_call", decision="started", reason="MODEL_CALL_STARTED", dur=14)
        if out_pii > 0:
            add(offset_min=off, req_id=rid, user=u, model="local-chat", stage="output_security", decision="allow", reason="PII_MASKED_OUTPUT", dur=150, pii=out_pii)
        add(offset_min=off, req_id=rid, user=u, model="local-chat", stage="model_call", decision="allow", reason="MASKED", dur=160)

    # 3. 3 chat requests blocked on input secret detection (multiple matches possible)
    for i in range(3):
        u = rng.choice(users[:5])
        rid = f"chat-sec-in-{seed}-{i:03d}"
        off = rng.randint(5, 120)
        add(offset_min=off, req_id=rid, user=u, model="local-chat", stage="input_security", decision="deny", reason="SECRET_DETECTED", dur=8, secrets=rng.randint(1, 2))

    # 4. 2 chat requests blocked on output secret detection
    for i in range(2):
        u = rng.choice(users[3:8])
        rid = f"chat-sec-out-{seed}-{i:03d}"
        off = rng.randint(5, 120)
        add(offset_min=off, req_id=rid, user=u, model="local-chat", stage="model_call", decision="started", reason="MODEL_CALL_STARTED", dur=10)
        add(offset_min=off, req_id=rid, user=u, model="local-chat", stage="output_security", decision="deny", reason="OUTPUT_BLOCKED", dur=140, secrets=1)

    # 5. 4 MCP denied operations (object authz / policy / output blocked)
    for i in range(4):
        u = rng.choice(users)
        rid = f"mcp-deny-{seed}-{i:03d}"
        off = rng.randint(5, 120)
        stage = "mcp_object_authz" if i < 2 else ("mcp_policy" if i == 2 else "mcp_output_security")
        reason = "FOREIGN_OBJECT_FORBIDDEN" if i < 2 else ("TOOL_PERMISSION_MISSING" if i == 2 else "TOOL_OUTPUT_BLOCKED")
        sec = 1 if stage == "mcp_output_security" else 0
        add(offset_min=off, req_id=rid, user=u, model="mcp:tickets.read", stage=stage, decision="deny", reason=reason, dur=18, secrets=sec)

    # 6. 1 policy admin event (must NOT count as chat_request or active employee user)
    add(offset_min=10, req_id=f"pol-adm-{seed}-001", user="demo-admin", model="policy", stage="policy_admin", decision="allow", reason="POLICY_PUBLISHED", dur=5)

    return events


async def run_seed_and_verify(database_url: str, seed: int) -> dict[str, object]:
    base_utc = datetime.now(UTC)
    events = generate_synthetic_events(seed=seed, base_utc=base_utc)
    expected = compute_overview_from_events(
        events,
        period="custom",
        from_utc=base_utc - timedelta(hours=4),
        to_utc=base_utc + timedelta(minutes=1),
    )

    engine, session_factory = create_engine_and_sessionmaker(database_url)
    try:
        async with session_factory() as session:
            for ev in events:
                session.add(
                    AuditEventRow(
                        timestamp_utc=ev.timestamp_utc,
                        request_id=ev.request_id,
                        user_alias=ev.user_alias,
                        model_alias=ev.model_alias,
                        stage=ev.stage,
                        decision=ev.decision,
                        reason_code=ev.reason_code,
                        policy_version=ev.policy_version,
                        duration_ms=ev.duration_ms,
                        secret_matches_count=ev.secret_matches_count,
                        pii_masked_count=ev.pii_masked_count,
                    )
                )
            await session.commit()

        async with session_factory() as session:
            actual_pg = await compute_overview_from_postgres(
                session,
                period="custom",
                from_utc=base_utc - timedelta(hours=4),
                to_utc=base_utc + timedelta(minutes=1),
            )
    finally:
        await engine.dispose()

    exp_d = expected.to_dict()
    act_d = actual_pg.to_dict()
    assert exp_d == act_d, f"Mismatch between Python and SQL aggregates: {exp_d} != {act_d}"
    return {"seed": seed, "events_inserted": len(events), "verified_kpis": act_d}


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed deterministic demo metrics and verify SQL aggregates.")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL", ""))
    args = parser.parse_args()
    if not args.database_url:
        raise SystemExit("DATABASE_URL or --database-url is required")
    result = asyncio.run(run_seed_and_verify(args.database_url, args.seed))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
