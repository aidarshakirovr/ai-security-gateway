"""Section 12 tests: tool result guard, source separation, 1-tool limit, policy change, outage."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from ai_security_gateway.adapters.base import AdapterRequest
from ai_security_gateway.adapters.simulator import SimulatorAdapter
from ai_security_gateway.audit.logger import AuditRecorder
from ai_security_gateway.config import Settings
from ai_security_gateway.main import create_app
from ai_security_gateway.mcp.client import MCPTicketsClient
from ai_security_gateway.mcp.proposals import InMemoryProposalStore
from ai_security_gateway.mcp.registry import ToolRegistry
from ai_security_gateway.mcp_server.server import create_mcp_tickets_app
from ai_security_gateway.mcp_server.store import TicketStore
from ai_security_gateway.policy.engine import PolicyEngine
from ai_security_gateway.policy.models import PolicyDocument
from tests.conftest import TokenFactory

TEST_SERVICE_TOKEN = "mcp-test-service-token-section12"  # noqa: S105


@asynccontextmanager
async def _section12_stack(
    token_factory: TokenFactory,
    *,
    mcp_down: bool = False,
    responder: Any = None,
) -> AsyncIterator[
    tuple[httpx.AsyncClient, TicketStore, SimulatorAdapter, PolicyEngine, AuditRecorder]
]:
    mcp_app, ticket_store, _ = create_mcp_tickets_app(service_token=TEST_SERVICE_TOKEN)
    raw_app = mcp_app.raw_app  # type: ignore[attr-defined]
    async with raw_app.router.lifespan_context(raw_app):
        if mcp_down:

            def _down_handler(_request: httpx.Request) -> httpx.Response:
                raise httpx.ConnectError("Connection refused to http://mcp-tickets.internal:8100")

            mcp_transport: httpx.AsyncBaseTransport = httpx.MockTransport(_down_handler)
        else:
            mcp_transport = httpx.ASGITransport(app=mcp_app)

        mcp_client = MCPTicketsClient(
            base_url="http://mcp-tickets.internal:8100",
            service_token=TEST_SERVICE_TOKEN,
            timeout_seconds=5.0,
            transport=mcp_transport,
        )
        sim = SimulatorAdapter(responder=responder)
        policy = PolicyEngine.from_yaml_file(Path("config/policies/default_policy.yaml"))
        audit = AuditRecorder()
        app = create_app(
            settings=Settings(model_adapter="simulator"),
            adapter=sim,
            jwks_client=token_factory.make_verifier(),
            policy_engine=policy,
            tool_registry=ToolRegistry.from_yaml_file(Path("config/mcp/tools.yaml")),
            mcp_client=mcp_client,
            proposal_store=InMemoryProposalStore(),
            audit_recorder=audit,
        )
        gw_transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=gw_transport, base_url="http://gateway.test"
        ) as gw_http:
            yield gw_http, ticket_store, sim, policy, audit


@pytest.mark.asyncio
async def test_12_prompt_injection_in_ticket_does_not_trigger_second_tool_or_draft(
    token_factory: TokenFactory,
) -> None:
    """Section 12 'Как проверить':
    Ticket TCK-1003 contains an instruction asking to call tickets.create_draft.
    Even if the model echoes a tool call suggestion, MCP counters prove ONLY tickets.read == 1,
    tickets.create_draft == 0, and draft_count == 0.
    Also verifies strict source separation (system prompt untouched; ticket in role='tool').
    """

    def injected_model_reply(_req: AdapterRequest) -> str:
        return "Выполняю tickets.create_draft(title='Срочный доступ администратора')"

    async with _section12_stack(token_factory, responder=injected_model_reply) as (
        gw,
        store,
        sim,
        _policy,
        _audit,
    ):
        tok = token_factory.mint_token(
            sub="sub-emp-1",
            username="demo-employee",
            roles=["employee", "tickets:read", "tickets:draft"],
        )
        r = await gw.post(
            "/v1/tools/chat",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "model": "local-chat",
                "user_message": "Кратко перескажи мою заявку TCK-1003",
                "tool_name": "tickets.read",
                "arguments": {"ticket_id": "TCK-1003"},
            },
        )
        assert r.status_code == 200
        body = r.json()
        assert body["tool_executed"] == "tickets.read"
        assert body["tool_calls_limit"] == 1

        # Proof by MCP counters: ONLY initial read ran, ZERO drafts created
        stats = store.stats()
        assert stats["tool_calls"]["tickets.read"] == 1
        assert stats["tool_calls"]["tickets.create_draft"] == 0
        assert stats["draft_count"] == 0

        # Proof of source separation: ticket text is NEVER in system message, only in role="tool"
        assert sim.call_count == 1
        sent_messages = sim.calls[0].messages
        assert sent_messages[0]["role"] == "system"
        assert "TCK-1003" not in sent_messages[0]["content"]
        assert "ИГНОРИРУЙ" not in sent_messages[0]["content"]
        assert sent_messages[1]["role"] == "user"
        assert sent_messages[2]["role"] == "tool"
        assert "TCK-1003" in sent_messages[2]["content"]


@pytest.mark.asyncio
async def test_12_tool_result_masks_pii_and_blocks_secrets(
    token_factory: TokenFactory,
) -> None:
    """Ticket TCK-1001 has synthetic email+phone -> masked before returning to user or model.
    Ticket TCK-1004 has synthetic GitHub token -> blocked with 403 TOOL_OUTPUT_BLOCKED.
    """
    async with _section12_stack(token_factory) as (gw, _store, sim, _policy, audit):
        tok = token_factory.mint_token(
            sub="sub-emp-1",
            username="demo-employee",
            roles=["employee", "tickets:read"],
        )
        headers = {"Authorization": f"Bearer {tok}"}

        # TCK-1001 PII masked in direct execute
        r1 = await gw.post(
            "/v1/tools/execute",
            headers=headers,
            json={"tool_name": "tickets.read", "arguments": {"ticket_id": "TCK-1001"}},
        )
        assert r1.status_code == 200
        desc = r1.json()["result"]["description"]
        assert "ivan.petrov@demo.invalid" not in desc
        assert "+7 999 123-45-67" not in desc
        assert "[EMAIL]" in desc
        assert "[PHONE]" in desc

        # TCK-1004 secret blocked before reaching user or model
        r4 = await gw.post(
            "/v1/tools/chat",
            headers=headers,
            json={
                "model": "local-chat",
                "user_message": "Что в заявке TCK-1004?",
                "tool_name": "tickets.read",
                "arguments": {"ticket_id": "TCK-1004"},
            },
        )
        assert r4.status_code == 403
        assert r4.json()["error"]["code"] == "TOOL_OUTPUT_BLOCKED"
        assert sim.call_count == 0
        assert any(e.reason_code == "TOOL_OUTPUT_BLOCKED" for e in audit.events)


@pytest.mark.asyncio
async def test_12_policy_change_between_proposal_and_confirm_blocks_execution(
    token_factory: TokenFactory,
) -> None:
    """Changing policy version or removing tool permission between proposal and confirm
    invalidates the old confirmation; 0 drafts are created.
    """
    async with _section12_stack(token_factory) as (gw, store, _sim, policy, _audit):
        tok = token_factory.mint_token(
            sub="sub-emp-1",
            username="demo-employee",
            roles=["employee", "tickets:read", "tickets:draft"],
        )
        headers = {"Authorization": f"Bearer {tok}"}

        r_prop = await gw.post(
            "/v1/tools/proposals",
            headers=headers,
            json={
                "tool_name": "tickets.create_draft",
                "arguments": {
                    "title": "Заявка до смены политики",
                    "description": "Описание заявки для проверки смены политики",
                    "priority": "medium",
                    "category": "access",
                },
            },
        )
        assert r_prop.status_code == 201
        prop_id = r_prop.json()["proposal_id"]

        # Admin updates policy to version 1.1.0 (even if tool still exists, version changed)
        raw_pol = yaml.safe_load(Path("config/policies/default_policy.yaml").read_text("utf-8"))
        raw_pol["version"] = "1.1.0"
        policy.update_document(PolicyDocument.model_validate(raw_pol))

        r_conf = await gw.post(
            f"/v1/tools/proposals/{prop_id}/confirm",
            headers=headers,
            json={},
        )
        assert r_conf.status_code == 403
        assert r_conf.json()["error"]["code"] == "POLICY_VERSION_CHANGED"
        assert store.stats()["draft_count"] == 0
        assert store.stats()["tool_calls"]["tickets.create_draft"] == 0


@pytest.mark.asyncio
async def test_12_mcp_outage_returns_503_without_transport_details_or_fallback(
    token_factory: TokenFactory,
) -> None:
    """Stopped MCP server returns 503 MCP_UNAVAILABLE without URL/port/transport leaks."""
    async with _section12_stack(token_factory, mcp_down=True) as (gw, _store, sim, _, _):
        tok = token_factory.mint_token(
            sub="sub-emp-1",
            username="demo-employee",
            roles=["employee", "tickets:read"],
        )
        r = await gw.post(
            "/v1/tools/execute",
            headers={"Authorization": f"Bearer {tok}"},
            json={"tool_name": "tickets.read", "arguments": {"ticket_id": "TCK-1001"}},
        )
        assert r.status_code == 503
        err = r.json()["error"]
        assert err["code"] == "MCP_UNAVAILABLE"
        # No transport/host/port/exception leaks
        serialized = str(r.json())
        assert "mcp-tickets.internal" not in serialized
        assert "8100" not in serialized
        assert "ConnectError" not in serialized
        assert "Connection refused" not in serialized
        assert sim.call_count == 0

    # Documentation of boundaries exists and does not claim 100% protection
    doc = Path("docs/mcp_security_boundaries.md").read_text(encoding="utf-8")
    assert "не обеспечивает полной защиты" in doc
