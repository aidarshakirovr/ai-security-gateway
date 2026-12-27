"""Section 08 tests: structured allow-listed audit, ordering, fail-closed audit, reconciliation."""

from __future__ import annotations

import logging
from dataclasses import fields

import pytest
from fastapi.testclient import TestClient

from ai_security_gateway.adapters.base import ModelAdapterUnavailableError
from ai_security_gateway.adapters.simulator import SimulatorAdapter
from ai_security_gateway.audit.logger import (
    ALLOWED_AUDIT_FIELDS,
    AuditEvent,
    AuditRecorder,
    AuditWriteError,
    reconcile_incomplete_operations,
)
from ai_security_gateway.main import create_app
from tests.conftest import TokenFactory


class _FailingAuditRecorder(AuditRecorder):
    """Test helper that fails on a specific call index (1-based) with AuditWriteError."""

    def __init__(self, *, fail_on_call: int) -> None:
        super().__init__()
        self._fail_on_call = fail_on_call
        self._calls = 0

    async def record(self, **kwargs: object) -> AuditEvent:
        self._calls += 1
        if self._calls == self._fail_on_call:
            raise AuditWriteError("Simulated audit database outage")
        return await super().record(**kwargs)  # type: ignore[arg-type]


def test_audit_event_schema_strictly_matches_allow_list() -> None:
    actual_fields = {f.name for f in fields(AuditEvent)}
    assert actual_fields == ALLOWED_AUDIT_FIELDS


def test_audit_order_records_start_before_model_and_completion_after(
    token_factory: TokenFactory,
) -> None:
    adapter = SimulatorAdapter()
    audit = AuditRecorder()
    app = create_app(
        adapter=adapter,
        jwks_client=token_factory.make_verifier(),
        audit_recorder=audit,
    )
    client = TestClient(app)
    token = token_factory.mint_token(roles=["employee"])

    resp = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Проверка порядка"}]},
    )
    assert resp.status_code == 200
    assert adapter.call_count == 1
    assert len(audit.events) == 2

    start_ev, end_ev = audit.events
    assert start_ev.request_id == end_ev.request_id
    assert start_ev.stage == "model_call"
    assert start_ev.decision == "started"
    assert start_ev.reason_code == "MODEL_CALL_STARTED"
    assert end_ev.stage == "model_call"
    assert end_ev.decision == "allow"
    assert end_ev.reason_code == "ALLOWED"
    assert start_ev.timestamp_utc <= end_ev.timestamp_utc
    assert reconcile_incomplete_operations(audit.events) == []


def test_mandatory_audit_failure_before_model_stops_call(
    token_factory: TokenFactory,
) -> None:
    adapter = SimulatorAdapter()
    audit = _FailingAuditRecorder(fail_on_call=1)
    app = create_app(
        adapter=adapter,
        jwks_client=token_factory.make_verifier(),
        audit_recorder=audit,
    )
    client = TestClient(app)
    token = token_factory.mint_token(roles=["employee"])

    resp = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Привет"}]},
    )
    assert resp.status_code == 503
    assert resp.json()["error"]["code"] == "AUDIT_UNAVAILABLE"
    assert adapter.call_count == 0


def test_post_call_audit_failure_blocks_delivery_without_retry_and_flags_reconciliation(
    token_factory: TokenFactory,
) -> None:
    adapter = SimulatorAdapter(responder=lambda _req: "Синтетический ответ модели")
    audit = _FailingAuditRecorder(fail_on_call=2)
    app = create_app(
        adapter=adapter,
        jwks_client=token_factory.make_verifier(),
        audit_recorder=audit,
    )
    client = TestClient(app)
    token = token_factory.mint_token(roles=["employee"])

    resp = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Запрос"}]},
    )
    assert resp.status_code == 503
    assert resp.json()["error"]["code"] == "AUDIT_UNAVAILABLE"
    # Model was called ONCE and NOT retried
    assert adapter.call_count == 1
    # Client did NOT receive the model output
    assert "Синтетический ответ модели" not in resp.text
    # Reconciliation flags the started operation as INCOMPLETE_AUDIT (never auto-success)
    incomplete = reconcile_incomplete_operations(audit.events)
    assert len(incomplete) == 1
    assert incomplete[0].status == "INCOMPLETE_AUDIT"
    assert incomplete[0].request_id == audit.events[0].request_id


def test_unique_marker_never_leaks_into_logs_audit_or_error_responses(
    token_factory: TokenFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Section 08 check: send unique marker through success, denials, validation, adapter error."""
    marker = "AISG_UNIQUE_CANARY_MARKER_948271"
    token = token_factory.mint_token(roles=["employee"])

    with caplog.at_level(logging.DEBUG):
        # 1. Successful path
        audit1 = AuditRecorder()
        app1 = create_app(
            adapter=SimulatorAdapter(),
            jwks_client=token_factory.make_verifier(),
            audit_recorder=audit1,
        )
        c1 = TestClient(app1)
        r_ok = c1.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={"model": "local-chat", "messages": [{"role": "user", "content": marker}]},
        )
        assert r_ok.status_code == 200

        # 2. Validation error (unknown field with marker)
        r_val = c1.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "model": "local-chat",
                "messages": [{"role": "user", "content": marker}],
                "extra_forbidden": marker,
            },
        )
        assert r_val.status_code == 422
        assert marker not in r_val.text

        # 3. Input secret block with marker
        r_sec = c1.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "model": "local-chat",
                "messages": [
                    {
                        "role": "user",
                        "content": f"{marker} api_key=" + "".join(["synth_", "sec_", "99887766"]),
                    }
                ],
            },
        )
        assert r_sec.status_code == 403
        assert marker not in r_sec.text

        # 4. Adapter exception containing marker must never leak into logs or client response
        audit2 = AuditRecorder()
        app2 = create_app(
            adapter=SimulatorAdapter(
                raise_error=ModelAdapterUnavailableError(f"upstream failed with {marker}")
            ),
            jwks_client=token_factory.make_verifier(),
            audit_recorder=audit2,
        )
        r_err = TestClient(app2).post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={"model": "local-chat", "messages": [{"role": "user", "content": marker}]},
        )
        assert r_err.status_code == 502
        assert marker not in r_err.text

    # Zero matches in all captured logs and all recorded audit events
    all_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert marker not in all_logs
    for ev in (*audit1.events, *audit2.events):
        assert marker not in repr(ev)
