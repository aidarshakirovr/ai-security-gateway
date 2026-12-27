"""Section 14 tests: 6 KPI units, Prometheus low-cardinality labels, Grafana & alerts."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from ai_security_gateway.audit.logger import AuditEvent
from ai_security_gateway.metrics.aggregates import compute_overview_from_events
from ai_security_gateway.metrics.prometheus import (
    REGISTRY,
    observe_audit_metrics,
    observe_dependency_error,
    render_prometheus_metrics,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_PROM_LABELS = {
    "request_id",
    "user",
    "user_id",
    "user_alias",
    "email",
    "phone",
    "text",
    "prompt",
    "reason",
    "reason_code",
}


def test_six_kpi_unit_definitions_no_double_count_and_input_output_split() -> None:
    now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC)

    def ev(
        rid: str,
        user: str,
        model: str,
        stage: str,
        dec: str,
        reason: str,
        dur: int,
        sec: int = 0,
        pii: int = 0,
    ) -> AuditEvent:
        return AuditEvent(now, rid, user, model, stage, dec, reason, "1.0.0", dur, sec, pii)

    events = [
        ev("req-1", "emp-a", "local-chat", "input_security", "allow", "PII_MASKED_INPUT", 5, 0, 2),
        ev("req-1", "emp-a", "local-chat", "model_call", "started", "MODEL_CALL_STARTED", 8),
        ev(
            "req-1", "emp-a", "local-chat", "output_security",
            "allow", "PII_MASKED_OUTPUT", 90, 0, 1,
        ),
        ev("req-1", "emp-a", "local-chat", "model_call", "allow", "MASKED", 95),
        ev("req-2", "emp-a", "local-chat", "input_security", "deny", "SECRET_DETECTED", 6, 2, 0),
        ev("req-2", "emp-a", "local-chat", "policy", "deny", "SECRET_DETECTED", 7),
        ev("req-3", "emp-b", "local-chat", "model_call", "started", "MODEL_CALL_STARTED", 10),
        ev("req-3", "emp-b", "local-chat", "output_security", "deny", "OUTPUT_BLOCKED", 110, 1, 0),
        ev(
            "mcp-op-1", "emp-c", "mcp:tickets.read", "mcp_object_authz",
            "deny", "FOREIGN_OBJECT_FORBIDDEN", 12,
        ),
        ev(
            "mcp-op-1", "emp-c", "mcp:tickets.read", "mcp_policy",
            "deny", "FOREIGN_OBJECT_FORBIDDEN", 13,
        ),
        ev("adm-1", "demo-admin", "policy", "policy_admin", "allow", "POLICY_PUBLISHED", 4),
    ]

    kpi = compute_overview_from_events(
        events,
        period="custom",
        from_utc=now - timedelta(hours=1),
        to_utc=now + timedelta(minutes=1),
    )
    assert kpi.chat_requests == 3
    assert kpi.policy_blocks == 2
    assert kpi.secrets_input == 2
    assert kpi.secrets_output == 1
    assert kpi.secrets_total == 3
    assert kpi.pii_masked_input == 2
    assert kpi.pii_masked_output == 1
    assert kpi.pii_masked_total == 3
    assert kpi.mcp_denials == 1
    assert kpi.active_users == 3


def test_prometheus_metrics_enforce_strict_low_cardinality_labels() -> None:
    observe_audit_metrics(
        stage="input_security",
        decision="deny",
        duration_ms=14,
        secret_matches_count=1,
        pii_masked_count=0,
    )
    observe_dependency_error("audit_db")

    for metric in REGISTRY.collect():
        for sample in metric.samples:
            bad = FORBIDDEN_PROM_LABELS.intersection(sample.labels.keys())
            assert not bad, f"Forbidden high-cardinality/PII labels on {metric.name}: {bad}"

    rendered = render_prometheus_metrics().decode("utf-8")
    assert "aisg_decisions_total" in rendered
    assert "aisg_request_duration_seconds_bucket" in rendered
    assert "aisg_dependency_errors_total" in rendered
    assert "aisg_security_findings_total" in rendered


def test_grafana_dashboard_and_local_prometheus_alerts_are_valid_and_real() -> None:
    dash_path = REPO_ROOT / "config/grafana/dashboards/ai_security_gateway.json"
    dash_text = dash_path.read_text(encoding="utf-8")
    dash = json.loads(dash_text)

    for spec_num in ("12450", "12 450", "243"):
        assert spec_num not in dash_text

    titles = [p["title"] for p in dash["panels"]]
    assert len(titles) >= 10
    assert any("p95" in t for t in titles)
    assert any("отказов" in t.lower() for t in titles)

    alerts_path = REPO_ROOT / "config/prometheus/alerts.yml"
    alerts = yaml.safe_load(alerts_path.read_text(encoding="utf-8"))
    rules = alerts["groups"][0]["rules"]
    names = {r["alert"] for r in rules}
    assert {"AISGAuditUnavailable", "AISGHighErrorRate"}.issubset(names)
    for r in rules:
        assert r["for"]
        assert r["labels"]["scope"] == "local_only"
        assert "webhook" not in json.dumps(r).lower()
