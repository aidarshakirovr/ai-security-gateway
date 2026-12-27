"""Section 02: modular architecture, fixed route, health endpoints, controlled failure."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import yaml
from fastapi import FastAPI

from ai_security_gateway.adapters.base import (
    AdapterRequest,
    ChatMessagePayload,
    ModelAdapterUnavailableError,
)
from ai_security_gateway.adapters.litellm_adapter import LiteLLMAdapter
from ai_security_gateway.adapters.simulator import SimulatorAdapter
from ai_security_gateway.api.health import router as health_router
from ai_security_gateway.policy.engine import PolicyEngine


@pytest.mark.asyncio
async def test_health_ready_returns_safe_status_without_connection_details() -> None:
    app = FastAPI()
    app.include_router(health_router)

    simulator = SimulatorAdapter()
    simulator.set_healthy(False)

    async def failing_db() -> bool:
        raise RuntimeError("postgresql://secret_user:secret_pass@postgres:5432/ai_gateway")

    app.state.policy_engine = PolicyEngine.from_yaml_file(
        Path("config/policies/default_policy.yaml")
    )
    app.state.adapter = simulator
    app.state.db_health_check = failing_db

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        live = await client.get("/health/live")
        ready = await client.get("/health/ready")

    assert live.status_code == 200
    assert live.json() == {"status": "ok"}

    assert ready.status_code == 503
    body = ready.json()
    assert body["status"] == "not_ready"
    assert body["dependencies"]["database"] == "unavailable"
    assert body["dependencies"]["model_backend"] == "unavailable"
    assert body["dependencies"]["policy"] == "ok"
    # Verify no connection parameters or secrets leak into readiness output
    raw = ready.text
    assert "secret_pass" not in raw
    assert "5432" not in raw
    assert "postgresql://" not in raw


@pytest.mark.asyncio
async def test_litellm_adapter_fails_controlled_when_ollama_stopped_no_external_redirect() -> None:
    """Simulates stopped Ollama behind LiteLLM and verifies no external fallback."""
    called_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        called_urls.append(str(request.url))
        return httpx.Response(
            status_code=503,
            json={"error": {"message": "Connection refused to http://ollama:11434"}},
        )

    adapter = LiteLLMAdapter(
        base_url="http://litellm:4000",
        api_key="local-test-key",
        allowed_alias="local-chat",
        transport=httpx.MockTransport(handler),
    )

    req = AdapterRequest(
        request_id="req-02-test",
        model_alias="local-chat",
        messages=(ChatMessagePayload(role="user", content="Проверка при остановленном Ollama"),),
    )

    with pytest.raises(ModelAdapterUnavailableError):
        await adapter.generate(req)

    # Strictly one call to the fixed internal LiteLLM endpoint, zero external redirects
    assert called_urls == ["http://litellm:4000/v1/chat/completions"]


@pytest.mark.asyncio
async def test_litellm_adapter_rejects_non_local_model_alias() -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(status_code=200, json={})

    adapter = LiteLLMAdapter(
        base_url="http://litellm:4000",
        api_key="local-test-key",
        allowed_alias="local-chat",
        transport=httpx.MockTransport(handler),
    )

    req = AdapterRequest(
        request_id="req-02-alias",
        model_alias="gpt-4o",
        messages=(ChatMessagePayload(role="user", content="test"),),
    )

    with pytest.raises(ModelAdapterUnavailableError):
        await adapter.generate(req)

    assert called is False


def test_compose_network_isolation_and_no_cloud_telemetry() -> None:
    compose = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
    assert compose["name"] == "aisg"
    assert compose["networks"]["aisg-db-net"]["internal"] is True
    assert compose["networks"]["aisg-model-net"]["internal"] is True

    # Postgres, Ollama, and LiteLLM must not publish host ports
    for svc in ("postgres", "ollama", "litellm"):
        assert "ports" not in compose["services"][svc]

    # Gateway and Keycloak bind strictly to 127.0.0.1
    for svc in ("keycloak", "gateway-sim", "gateway-local"):
        for port_mapping in compose["services"][svc]["ports"]:
            assert port_mapping.startswith("127.0.0.1:")

    litellm_cfg = yaml.safe_load(Path("config/litellm/config.yaml").read_text(encoding="utf-8"))
    assert len(litellm_cfg["model_list"]) == 1
    assert litellm_cfg["model_list"][0]["model_name"] == "local-chat"
    assert litellm_cfg["litellm_settings"]["telemetry"] is False
