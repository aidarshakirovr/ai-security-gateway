"""Section 01 verification: working FastAPI prototype with counting simulator."""

from __future__ import annotations

import httpx
import pytest

from ai_security_gateway.adapters.simulator import SimulatorAdapter
from ai_security_gateway.main import create_app
from tests.conftest import TokenFactory


@pytest.mark.asyncio
async def test_first_allowed_request_through_simulator(token_factory: TokenFactory) -> None:
    simulator = SimulatorAdapter()
    app = create_app(adapter=simulator, jwks_client=token_factory.make_verifier())
    token = token_factory.mint_token(roles=["employee"])

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "model": "local-chat",
                "messages": [{"role": "user", "content": "Привет, проверь шлюз"}],
                "stream": False,
            },
        )

    assert response.status_code == 200
    body = response.json()
    assert body["model"] == "local-chat"
    assert body["choices"][0]["message"]["content"] == "echo:Привет, проверь шлюз"
    assert simulator.call_count == 1
