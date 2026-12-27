"""Section 06 tests: secret blocking rules, priority, boundaries, versioning, fail-closed 503."""

from __future__ import annotations

import time

from fastapi.testclient import TestClient

from ai_security_gateway.adapters.simulator import SimulatorAdapter
from ai_security_gateway.audit.logger import AuditRecorder
from ai_security_gateway.main import create_app
from ai_security_gateway.quota.store import InMemoryQuotaStore
from ai_security_gateway.security.secrets import SecretInspector
from tests.conftest import TokenFactory


def _fake_private_key() -> str:
    return "".join(["-----BEGIN ", "RSA PRIVATE ", "KEY-----\nFAKE_SYNTHETIC_BODY_0001"])


def _fake_bearer_header() -> str:
    return "Authorization: Bearer " + "".join(["synth", "Token", "1234567890", "ABCDEF"])


def _fake_api_key_assignment() -> str:
    return "api_key=" + "".join(["synthetic_", "key_", "value_9876543210"])


def _fake_prefixed_token() -> str:
    return "".join(["sk-", "synthetic", "0000111122223333"])


def _make_app(
    token_factory: TokenFactory,
    *,
    inspector: SecretInspector | None = None,
    quota_store: InMemoryQuotaStore | None = None,
) -> tuple[TestClient, SimulatorAdapter, AuditRecorder]:
    adapter = SimulatorAdapter()
    audit = AuditRecorder()
    app = create_app(
        adapter=adapter,
        jwks_client=token_factory.make_verifier(),
        audit_recorder=audit,
        security_inspector=inspector,
        quota_store=quota_store,
    )
    return TestClient(app), adapter, audit


def test_secret_rules_cover_private_key_auth_header_and_api_key(
    token_factory: TokenFactory,
) -> None:
    token = token_factory.mint_token(roles=["employee"])
    samples = [
        ("private_key", _fake_private_key()),
        ("auth_header", _fake_bearer_header()),
        ("api_key", _fake_api_key_assignment()),
        ("prefixed_token", _fake_prefixed_token()),
    ]
    for _label, sample in samples:
        client, adapter, audit = _make_app(token_factory)
        resp = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={"model": "local-chat", "messages": [{"role": "user", "content": sample}]},
        )
        assert resp.status_code == 403
        body = resp.json()
        assert body["error"]["code"] == "SECRET_DETECTED"
        assert adapter.call_count == 0
        # Never echo secret fragment in error message or audit
        assert sample[:12] not in body["error"]["message"]
        assert len(audit.events) == 1
        assert audit.events[0].stage == "input_security"
        assert audit.events[0].decision == "deny"
        assert audit.events[0].reason_code == "SECRET_DETECTED"
        assert "sec-1.0.0" in audit.events[0].policy_version


def test_secret_and_email_in_same_dialog_blocks_with_zero_calls(
    token_factory: TokenFactory,
) -> None:
    """Section 06 'Как проверить': secret + email -> 403, SECRET_DETECTED, 0 calls, 1 deny event."""
    client, adapter, audit = _make_app(token_factory)
    token = token_factory.mint_token(roles=["employee"])
    secret = _fake_api_key_assignment()

    resp = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "model": "local-chat",
            "messages": [
                {"role": "user", "content": "Напиши письмо на test@example.invalid"},
                {"role": "user", "content": f"Вот параметры подключения: {secret}"},
            ],
        },
    )
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "SECRET_DETECTED"
    assert adapter.call_count == 0
    assert len(audit.events) == 1
    assert audit.events[0].decision == "deny"
    assert audit.events[0].reason_code == "SECRET_DETECTED"


def test_priority_policy_and_quota_run_before_secret_inspection(
    token_factory: TokenFactory,
) -> None:
    # 1. Policy deny runs before secret check
    client, adapter, audit = _make_app(token_factory)
    auditor_token = token_factory.mint_token(roles=["auditor"])
    resp_policy = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {auditor_token}"},
        json={
            "model": "local-chat",
            "messages": [{"role": "user", "content": _fake_api_key_assignment()}],
        },
    )
    assert resp_policy.status_code == 403
    assert resp_policy.json()["error"]["code"] == "ROLE_MODEL_FORBIDDEN"
    assert adapter.call_count == 0
    assert audit.events[-1].stage == "policy"

    # 2. Quota check runs before secret check
    quota = InMemoryQuotaStore()
    client_q, adapter_q, audit_q = _make_app(token_factory, quota_store=quota)
    emp_token = token_factory.mint_token(sub="quota-prio-user", roles=["employee"])
    # Exhaust 10/min quota with clean requests
    for i in range(10):
        r = client_q.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {emp_token}"},
            json={"model": "local-chat", "messages": [{"role": "user", "content": f"hi {i}"}]},
        )
        assert r.status_code == 200
    # 11th request contains a secret -> must get 429 RATE_LIMIT_EXCEEDED, not 403 SECRET_DETECTED
    r_over = client_q.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {emp_token}"},
        json={
            "model": "local-chat",
            "messages": [{"role": "user", "content": _fake_api_key_assignment()}],
        },
    )
    assert r_over.status_code == 429
    assert r_over.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
    assert "Retry-After" in r_over.headers
    assert adapter_q.call_count == 10
    assert audit_q.events[-1].stage == "quota"


def test_cross_message_boundary_secret_and_pii_are_blocked(
    token_factory: TokenFactory,
) -> None:
    token = token_factory.mint_token(roles=["employee"])

    # Secret split across two adjacent messages
    client, adapter, audit = _make_app(token_factory)
    resp_sec = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "model": "local-chat",
            "messages": [
                {"role": "user", "content": "api_key="},
                {"role": "user", "content": "".join(["synthetic_", "split_", "secret_998877"])},
            ],
        },
    )
    assert resp_sec.status_code == 403
    assert resp_sec.json()["error"]["code"] == "SECRET_DETECTED"
    assert adapter.call_count == 0
    assert audit.events[0].decision == "deny"

    # PII (email) split across two adjacent messages -> ambiguous boundary, must block
    client2, adapter2, audit2 = _make_app(token_factory)
    resp_pii = client2.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "model": "local-chat",
            "messages": [
                {"role": "user", "content": "Почта сотрудника: split.user@"},
                {"role": "user", "content": "example.invalid"},
            ],
        },
    )
    assert resp_pii.status_code == 403
    assert resp_pii.json()["error"]["code"] == "AMBIGUOUS_BOUNDARY_DETECTED"
    assert adapter2.call_count == 0
    assert audit2.events[0].decision == "deny"


def test_fail_closed_503_when_rules_missing_or_inspection_times_out(
    token_factory: TokenFactory,
) -> None:
    token = token_factory.mint_token(roles=["employee"])

    # 1. Rules failed to load (rules=None)
    broken_inspector = SecretInspector(rules=None)
    client1, adapter1, audit1 = _make_app(token_factory, inspector=broken_inspector)
    resp1 = client1.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Привет"}]},
    )
    assert resp1.status_code == 503
    assert resp1.json()["error"]["code"] == "SECURITY_INSPECTOR_UNAVAILABLE"
    assert adapter1.call_count == 0
    assert audit1.events[0].stage == "input_security"
    assert audit1.events[0].decision == "error"

    # 2. Inspection exceeded timeout
    slow_inspector = SecretInspector(
        timeout_seconds=0.01,
        pre_check_hook=lambda: time.sleep(0.03),
    )
    client2, adapter2, audit2 = _make_app(token_factory, inspector=slow_inspector)
    resp2 = client2.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Привет"}]},
    )
    assert resp2.status_code == 503
    assert resp2.json()["error"]["code"] == "SECURITY_INSPECTION_TIMEOUT"
    assert adapter2.call_count == 0
    assert audit2.events[0].stage == "input_security"
    assert audit2.events[0].decision == "error"
