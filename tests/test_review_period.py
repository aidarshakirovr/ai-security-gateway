from datetime import UTC, datetime, timedelta

from ai_security_gateway.audit.logger import AuditEvent
from ai_security_gateway.metrics.aggregates import compute_overview_from_events


def test_unknown_period_falls_back_to_one_day() -> None:
    now = datetime(2026, 12, 30, tzinfo=UTC)
    old = AuditEvent(
        now - timedelta(hours=48), "req", "lab", "local-chat", "input_security",
        "allow", "OK", "1", 1, 0, 0,
    )
    result = compute_overview_from_events([old], period="24H", to_utc=now)
    assert result.period == "24h"
    assert result.chat_requests == 0
    assert compute_overview_from_events([old], period="all", to_utc=now).chat_requests == 1
    custom = compute_overview_from_events(
        [old], period="custom", from_utc=now - timedelta(days=3), to_utc=now
    )
    assert custom.period == "custom" and custom.chat_requests == 1
