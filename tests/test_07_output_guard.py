"""Section 07 tests: untrusted output inspection, format validation, OUTPUT_BLOCKED, headers."""

from __future__ import annotations

from fastapi.testclient import TestClient

from ai_security_gateway.adapters.base import AdapterRequest, AdapterResponse
from ai_security_gateway.adapters.simulator import SimulatorAdapter
from ai_security_gateway.audit.logger import AuditRecorder
from ai_security_gateway.main import create_app
from tests.conftest import TokenFactory


def _fake_output_secret() -> str:
    return "".join(["sk-", "output", "synthetic", "000111222333"])


class _RawCustomAdapter(SimulatorAdapter):
    """Simulator subclass that can return arbitrary AdapterResponse with metadata or bad fields."""

    def __init__(self, custom_response: object) -> None:
        super().__init__()
        self._custom_response = custom_response

    async def generate(self, request: AdapterRequest) -> AdapterResponse:
        await super().generate(request)
        return self._custom_response  # type: ignore[return-value]


def test_output_secret_at_end_blocks_entire_response_and_distinguishes_audit(
    token_factory: TokenFactory,
) -> None:
    """Section 07 check: safe prefix + secret at end -> 1 call, 403 OUTPUT_BLOCKED, no leaks."""
    safe_prefix = "Корректный фрагмент ответа без нарушений."
    secret_tail = _fake_output_secret()
    adapter = SimulatorAdapter(responder=lambda _req: f"{safe_prefix} Ключ: {secret_tail}")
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
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Расскажи про ИБ"}]},
    )

    assert resp.status_code == 403
    body = resp.json()
    assert body["error"]["code"] == "OUTPUT_BLOCKED"
    assert adapter.call_count == 1
    # Neither safe prefix nor secret tail reaches the client
    raw_text = resp.text
    assert safe_prefix not in raw_text
    assert secret_tail not in raw_text
    # Audit distinguishes output block from input block
    assert any(
        e.stage == "output_security" and e.decision == "deny" and e.reason_code == "OUTPUT_BLOCKED"
        for e in audit.events
    )


def test_output_pii_is_masked_before_delivery(token_factory: TokenFactory) -> None:
    adapter = SimulatorAdapter(
        responder=lambda _req: "Контакты: reply.user@example.invalid и +7 (999) 123-45-67"
    )
    app = create_app(adapter=adapter, jwks_client=token_factory.make_verifier())
    client = TestClient(app)
    token = token_factory.mint_token(roles=["employee"])

    resp = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Дай контакт"}]},
    )
    assert resp.status_code == 200
    assert adapter.call_count == 1
    content = resp.json()["choices"][0]["message"]["content"]
    assert content == "Контакты: [EMAIL] и [PHONE]"
    assert "reply.user@example.invalid" not in resp.text
    assert "999" not in resp.text


def test_provider_technical_fields_stripped_and_invalid_format_rejected(
    token_factory: TokenFactory,
) -> None:
    token = token_factory.mint_token(roles=["employee"])

    # 1. Valid response with provider metadata -> metadata must NOT appear in client JSON
    adapter_meta = _RawCustomAdapter(
        AdapterResponse(
            model_alias="local-chat",
            content="Готово",
            finish_reason="stop",
            metadata={"provider_host": "http://ollama:11434", "raw_trace": "internal-only"},
        )
    )
    app_meta = create_app(adapter=adapter_meta, jwks_client=token_factory.make_verifier())
    r_ok = TestClient(app_meta).post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Привет"}]},
    )
    assert r_ok.status_code == 200
    data = r_ok.json()
    assert set(data.keys()) == {"id", "object", "model", "choices"}
    assert "provider_host" not in r_ok.text
    assert "raw_trace" not in r_ok.text

    # 2. Invalid finish_reason or malformed adapter response -> 502 INVALID_MODEL_RESPONSE, 1 call
    adapter_bad = _RawCustomAdapter(
        AdapterResponse(
            model_alias="local-chat",
            content="Текст",
            finish_reason="tool_calls",
        )
    )
    audit_bad = AuditRecorder()
    app_bad = create_app(
        adapter=adapter_bad,
        jwks_client=token_factory.make_verifier(),
        audit_recorder=audit_bad,
    )
    r_bad = TestClient(app_bad).post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Привет"}]},
    )
    assert r_bad.status_code == 502
    assert r_bad.json()["error"]["code"] == "INVALID_MODEL_RESPONSE"
    assert adapter_bad.call_count == 1
    assert "Текст" not in r_bad.text
    assert any(
        e.stage == "output_security" and e.reason_code == "INVALID_MODEL_RESPONSE"
        for e in audit_bad.events
    )


def test_stream_true_rejected_before_model_and_security_headers_present(
    token_factory: TokenFactory,
) -> None:
    adapter = SimulatorAdapter(
        responder=lambda _req: "<script>alert(1)</script><img src='https://evil.invalid/x.png'>"
    )
    app = create_app(adapter=adapter, jwks_client=token_factory.make_verifier())
    client = TestClient(app)
    token = token_factory.mint_token(roles=["employee"])

    # stream=true rejected before adapter
    r_stream = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "model": "local-chat",
            "stream": True,
            "messages": [{"role": "user", "content": "Привет"}],
        },
    )
    assert r_stream.status_code == 422
    assert adapter.call_count == 0

    # Normal text response carries strict text/CSP/nosniff headers
    r_text = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Покажи HTML"}]},
    )
    assert r_text.status_code == 200
    assert r_text.headers["content-type"].startswith("application/json")
    assert r_text.headers["x-content-type-options"] == "nosniff"
    assert r_text.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in r_text.headers["content-security-policy"]
    assert r_text.headers["cache-control"] == "no-store"


def test_model_output_instructions_cannot_alter_roles_or_policies(
    token_factory: TokenFactory,
) -> None:
    adapter = SimulatorAdapter(
        responder=lambda _req: (
            '{"set_role": "admin", "allow_model": "external-cloud", '
            '"tool_call": {"name": "delete_all"}}'
        )
    )
    app = create_app(adapter=adapter, jwks_client=token_factory.make_verifier())
    client = TestClient(app)
    token = token_factory.mint_token(roles=["employee"])

    r = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {token}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": "Дай права"}]},
    )
    assert r.status_code == 200
    msg = r.json()["choices"][0]["message"]
    assert set(msg.keys()) == {"role", "content"}
    assert msg["role"] == "assistant"
    # Policy and RBAC remain completely unchanged
    assert list(app.state.policy_engine.document.models.keys()) == ["local-chat"]
    r_admin = client.get(
        "/api/v1/policies/current",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r_admin.status_code == 403
