"""Low-cardinality Prometheus metrics for AI Security Gateway.

Strictly forbids high-cardinality or sensitive labels (no request_id, user_id, email,
dialog text, or free-form reason strings).
"""

from __future__ import annotations

import logging
import threading

from prometheus_client import (
    CollectorRegistry,
    Counter,
    Histogram,
    generate_latest,
    start_http_server,
)

logger = logging.getLogger("ai_security_gateway.metrics")

ALLOWED_DEPENDENCIES: frozenset[str] = frozenset(
    {"audit_db", "quota_db", "jwks", "model_adapter", "mcp_server", "policy_db"}
)
ALLOWED_DIRECTIONS: frozenset[str] = frozenset({"input", "output"})
ALLOWED_CATEGORIES: frozenset[str] = frozenset({"secret", "pii"})

REGISTRY = CollectorRegistry(auto_describe=True)

DECISIONS_TOTAL = Counter(
    "aisg_decisions_total",
    "Total gateway decisions partitioned strictly by low-cardinality stage and decision",
    labelnames=("stage", "decision"),
    registry=REGISTRY,
)

REQUEST_DURATION_SECONDS = Histogram(
    "aisg_request_duration_seconds",
    "Gateway stage processing duration in seconds",
    labelnames=("stage",),
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 15.0, 30.0),
    registry=REGISTRY,
)

DEPENDENCY_ERRORS_TOTAL = Counter(
    "aisg_dependency_errors_total",
    "Total errors communicating with internal dependencies",
    labelnames=("dependency",),
    registry=REGISTRY,
)

SECURITY_FINDINGS_TOTAL = Counter(
    "aisg_security_findings_total",
    "Total detected secrets and masked PII fragments split by direction",
    labelnames=("direction", "category"),
    registry=REGISTRY,
)

_metrics_server_started = False
_metrics_server_lock = threading.Lock()


def observe_audit_metrics(
    *,
    stage: str,
    decision: str,
    duration_ms: int,
    secret_matches_count: int = 0,
    pii_masked_count: int = 0,
) -> None:
    """Update Prometheus metrics from a validated low-cardinality audit event."""
    DECISIONS_TOTAL.labels(stage=stage, decision=decision).inc()
    REQUEST_DURATION_SECONDS.labels(stage=stage).observe(max(0.0, duration_ms / 1000.0))

    if stage == "input_security":
        if secret_matches_count > 0:
            SECURITY_FINDINGS_TOTAL.labels(direction="input", category="secret").inc(
                secret_matches_count
            )
        if pii_masked_count > 0:
            SECURITY_FINDINGS_TOTAL.labels(direction="input", category="pii").inc(
                pii_masked_count
            )
    elif stage in {"output_security", "mcp_output_security"}:
        if secret_matches_count > 0:
            SECURITY_FINDINGS_TOTAL.labels(direction="output", category="secret").inc(
                secret_matches_count
            )
        if pii_masked_count > 0:
            SECURITY_FINDINGS_TOTAL.labels(direction="output", category="pii").inc(
                pii_masked_count
            )


def observe_dependency_error(dependency: str) -> None:
    """Increment dependency error counter using a fixed enum label."""
    safe_dep = dependency if dependency in ALLOWED_DEPENDENCIES else "unknown"
    DEPENDENCY_ERRORS_TOTAL.labels(dependency=safe_dep).inc()


def render_prometheus_metrics() -> bytes:
    return generate_latest(REGISTRY)


def start_internal_metrics_server(port: int) -> None:
    """Start internal-only Prometheus HTTP server (never published to host ports)."""
    global _metrics_server_started
    with _metrics_server_lock:
        if _metrics_server_started:
            return
        try:
            start_http_server(port=port, addr="0.0.0.0", registry=REGISTRY)  # noqa: S104
            _metrics_server_started = True
            logger.info("Internal Prometheus metrics server started on port %d", port)
        except OSError as exc:
            logger.warning("Could not bind internal metrics port %d: %s", port, exc)
