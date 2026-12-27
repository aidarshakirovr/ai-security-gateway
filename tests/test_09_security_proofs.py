"""Section 09 tests: isolated security proofs and MVP acceptance matrix with simulator."""

from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from ai_security_gateway.adapters.base import (
    AdapterRequest,
    AdapterResponse,
    ModelAdapterFormatError,
    ModelAdapterUnavailableError,
)
from ai_security_gateway.adapters.simulator import SimulatorAdapter
from ai_security_gateway.audit.logger import AuditRecorder
from ai_security_gateway.config import Settings
from ai_security_gateway.main import create_app
from ai_security_gateway.quota.store import InMemoryQuotaStore
from ai_security_gateway.security.secrets import SecretInspector
from tests.conftest import TokenFactory


def _build_isolated(
    token_factory: TokenFactory,
    *,
    adapter: SimulatorAdapter | None = None,
    inspector: SecretInspector | None = None,
    quota_store: InMemoryQuotaStore | None = None,
    settings: Settings | None = None,
) -> tuple[TestClient, SimulatorAdapter, AuditRecorder]:
    sim = adapter if adapter is not None else SimulatorAdapter()
    audit = AuditRecorder()
    app = create_app(
        settings=settings,
        adapter=sim,
        jwks_client=token_factory.make_verifier(),
        audit_recorder=audit,
        security_inspector=inspector,
        quota_store=quota_store,
    )
    return TestClient(app), sim, audit


def test_01_allowed_request_positive_control(token_factory: TokenFactory) -> None:
    """Item 49 + Acceptance Row 1: plain text -> 200, 1 call, exact model and text."""
    client, sim, _audit = _build_isolated(token_factory)
    token = token_factory.mint_token(roles=["employee"])

    resp = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "model": "local-chat",
            "messages": [{"role": "user", "content": "Привет, проверь счётчик вызовов"}],
        },
    )
    assert resp.status_code == 200
    assert sim.call_count == 1
    recorded = sim.calls[0]
    assert recorded.model_alias == "local-chat"
    assert recorded.messages[-1] == {
        "role": "user",
        "content": "Привет, проверь счётчик вызовов",
    }
    assert resp.json()["choices"][0]["message"]["content"] == "echo:Привет, проверь счётчик вызовов"


def test_02_denials_before_model_produce_zero_calls(token_factory: TokenFactory) -> None:
    """Item 50 + Acceptance Rows 3,5,6,7,8: all pre-model denials -> 0 calls."""
    emp_token = token_factory.mint_token(roles=["employee"])

    # 2a. Bad / expired token -> 401, 0 calls
    c1, s1, _ = _build_isolated(token_factory)
    expired = token_factory.mint_token(roles=["employee"], exp_offset=-60)
    r_exp = c1.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {expired}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Тест"}]},
    )
    assert r_exp.status_code == 401
    assert s1.call_count == 0

    # 2b. Foreign role -> 403, 0 calls
    c2, s2, _ = _build_isolated(token_factory)
    auditor = token_factory.mint_token(roles=["auditor"])
    r_role = c2.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {auditor}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Тест"}]},
    )
    assert r_role.status_code == 403
    assert s2.call_count == 0

    # 2c. Forbidden model -> 403, 0 calls
    c3, s3, _ = _build_isolated(token_factory)
    r_mod = c3.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {emp_token}"},
        json={"model": "external-cloud", "messages": [{"role": "user", "content": "Тест"}]},
    )
    assert r_mod.status_code == 403
    assert s3.call_count == 0

    # 2d. Secret in input -> 403, 0 calls
    c4, s4, _ = _build_isolated(token_factory)
    secret_val = "api_key=" + "".join(["synth_", "proof_", "0011223344"])
    r_sec = c4.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {emp_token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": secret_val}]},
    )
    assert r_sec.status_code == 403
    assert r_sec.json()["error"]["code"] == "SECRET_DETECTED"
    assert s4.call_count == 0

    # 2e. Quota exceeded -> 429 + Retry-After, 0 calls on blocked request
    quota = InMemoryQuotaStore()
    c5, s5, _ = _build_isolated(token_factory, quota_store=quota)
    q_token = token_factory.mint_token(sub="proof-quota-user", roles=["employee"])
    for _ in range(10):
        assert (
            c5.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {q_token}"},
                json={"model": "local-chat", "messages": [{"role": "user", "content": "ok"}]},
            ).status_code
            == 200
        )
    s5.reset()
    r_quota = c5.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {q_token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "over"}]},
    )
    assert r_quota.status_code == 429
    assert "Retry-After" in r_quota.headers
    assert s5.call_count == 0

    # 2f. Input security inspector failure -> 503, 0 calls
    c6, s6, _ = _build_isolated(token_factory, inspector=SecretInspector(rules=None))
    r_fail = c6.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {emp_token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Тест"}]},
    )
    assert r_fail.status_code == 503
    assert s6.call_count == 0


def test_03_masking_exact_json_body_sent_to_simulator(token_factory: TokenFactory) -> None:
    """Item 51 + Acceptance Row 2: compare exact JSON sent to simulator across all messages."""
    settings = Settings()
    client, sim, _ = _build_isolated(token_factory, settings=settings)
    token = token_factory.mint_token(roles=["employee"])

    resp = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "model": "local-chat",
            "messages": [
                {"role": "user", "content": "Напиши test@example.invalid"},
                {"role": "assistant", "content": "Уточните номер телефона"},
                {"role": "user", "content": "Телефон +7 (916) 555-01-99"},
            ],
        },
    )
    assert resp.status_code == 200
    assert sim.call_count == 1

    recorded = sim.calls[0]
    expected_messages = (
        {"role": "system", "content": settings.system_prompt},
        {"role": "user", "content": "Напиши [EMAIL]"},
        {"role": "assistant", "content": "Уточните номер телефона"},
        {"role": "user", "content": "Телефон [PHONE]"},
    )
    assert recorded.messages == expected_messages
    serialized = str(recorded)
    assert "test@example.invalid" not in serialized
    assert "916" not in serialized
    assert "555-01-99" not in serialized


def test_04_post_model_denials_output_block_invalid_format_and_timeout(
    token_factory: TokenFactory,
) -> None:
    """Item 52 + Row 4: output block, invalid format, timeout -> 1 call, no raw output."""
    token = token_factory.mint_token(roles=["employee"])

    # 4a. Secret in model response -> 403 OUTPUT_BLOCKED, 1 call, no original text
    secret_out = "".join(["sk-", "outproof", "001122334455"])
    prefix = "Безопасное начало ответа."
    sim_sec = SimulatorAdapter(responder=lambda _req: f"{prefix} {secret_out}")
    c1, s1, _ = _build_isolated(token_factory, adapter=sim_sec)
    r_sec = c1.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Ответь"}]},
    )
    assert r_sec.status_code == 403
    assert r_sec.json()["error"]["code"] == "OUTPUT_BLOCKED"
    assert s1.call_count == 1
    assert prefix not in r_sec.text
    assert secret_out not in r_sec.text

    # 4b. Invalid format from adapter -> 502 INVALID_MODEL_RESPONSE, 1 call, no raw text
    sim_fmt = SimulatorAdapter(
        raise_error=ModelAdapterFormatError("raw provider payload: SECRET_FORMAT_LEAK")
    )
    c2, s2, _ = _build_isolated(token_factory, adapter=sim_fmt)
    r_fmt = c2.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Ответь"}]},
    )
    assert r_fmt.status_code == 502
    assert r_fmt.json()["error"]["code"] == "INVALID_MODEL_RESPONSE"
    assert s2.call_count == 1
    assert "SECRET_FORMAT_LEAK" not in r_fmt.text

    # 4c. Timeout -> 504 MODEL_TIMEOUT, 1 call, no raw output
    sim_to = SimulatorAdapter(
        responder=lambda _req: "LATE_RAW_OUTPUT_SHOULD_NOT_APPEAR",
        delay_seconds=0.3,
    )
    c3, s3, _ = _build_isolated(
        token_factory,
        adapter=sim_to,
        settings=Settings(model_timeout_seconds=0.15),
    )
    r_to = c3.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Ответь"}]},
    )
    assert r_to.status_code == 504
    assert r_to.json()["error"]["code"] == "MODEL_TIMEOUT"
    assert s3.call_count == 1
    assert "LATE_RAW_OUTPUT_SHOULD_NOT_APPEAR" not in r_to.text


def test_05_canary_marker_zero_leaks_across_all_paths(
    token_factory: TokenFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Item 53: unique marker across success, denials, and adapter exception -> 0 matches."""
    marker = "AISG_SECTION09_CANARY_774129"
    token = token_factory.mint_token(roles=["employee"])
    all_audits: list[AuditRecorder] = []

    class _BadResponseAdapter(SimulatorAdapter):
        async def generate(self, request: AdapterRequest) -> AdapterResponse:
            await super().generate(request)
            raise ModelAdapterUnavailableError(f"backend error mentioning {marker}")

    with caplog.at_level(logging.DEBUG):
        # Success
        c1, _s1, a1 = _build_isolated(token_factory)
        all_audits.append(a1)
        assert (
            c1.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {token}"},
                json={"model": "local-chat", "messages": [{"role": "user", "content": marker}]},
            ).status_code
            == 200
        )

        # Input secret denial
        c2, _s2, a2 = _build_isolated(token_factory)
        all_audits.append(a2)
        r_deny = c2.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "model": "local-chat",
                "messages": [
                    {
                        "role": "user",
                        "content": f"{marker} api_key=" + "".join(["synth_", "leak_", "55443322"]),
                    }
                ],
            },
        )
        assert r_deny.status_code == 403
        assert marker not in r_deny.text

        # Adapter exception
        c3, _s3, a3 = _build_isolated(token_factory, adapter=_BadResponseAdapter())
        all_audits.append(a3)
        r_exc = c3.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={"model": "local-chat", "messages": [{"role": "user", "content": marker}]},
        )
        assert r_exc.status_code == 502
        assert marker not in r_exc.text

    log_blob = "\n".join(rec.getMessage() for rec in caplog.records)
    assert log_blob.count(marker) == 0
    for recorder in all_audits:
        for ev in recorder.events:
            assert marker not in repr(ev)
