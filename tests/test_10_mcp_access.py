"""Section 10 tests: MCP server, registry, permissions, object authz, schema, isolation."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest
import yaml

from ai_security_gateway.audit.logger import AuditRecorder
from ai_security_gateway.config import Settings
from ai_security_gateway.main import create_app
from ai_security_gateway.mcp.client import MCPTicketsClient
from ai_security_gateway.mcp.registry import ToolRegistry
from ai_security_gateway.mcp_server.server import create_mcp_tickets_app
from ai_security_gateway.mcp_server.store import TicketStore
from ai_security_gateway.policy.engine import PolicyEngine
from tests.conftest import TokenFactory

TEST_SERVICE_TOKEN = "mcp-test-service-token-1234567890"  # noqa: S105


@asynccontextmanager
async def _mcp_gateway_stack(
    token_factory: TokenFactory,
) -> AsyncIterator[tuple[httpx.AsyncClient, TicketStore, AuditRecorder, httpx.AsyncClient]]:
    mcp_app, ticket_store, _ = create_mcp_tickets_app(service_token=TEST_SERVICE_TOKEN)
    raw_app = mcp_app.raw_app  # type: ignore[attr-defined]
    async with raw_app.router.lifespan_context(raw_app):
        mcp_transport = httpx.ASGITransport(app=mcp_app)
        mcp_client = MCPTicketsClient(
            base_url="http://mcp-tickets.internal:8100",
            service_token=TEST_SERVICE_TOKEN,
            timeout_seconds=5.0,
            transport=mcp_transport,
        )
        audit = AuditRecorder()
        app = create_app(
            settings=Settings(model_adapter="simulator"),
            jwks_client=token_factory.make_verifier(),
            policy_engine=PolicyEngine.from_yaml_file(Path("config/policies/default_policy.yaml")),
            tool_registry=ToolRegistry.from_yaml_file(Path("config/mcp/tools.yaml")),
            mcp_client=mcp_client,
            audit_recorder=audit,
        )
        gw_transport = httpx.ASGITransport(app=app)
        async with (
            httpx.AsyncClient(transport=gw_transport, base_url="http://gateway.test") as gw_http,
            httpx.AsyncClient(
                transport=mcp_transport, base_url="http://mcp-tickets.internal:8100"
            ) as mcp_raw_http,
        ):
            yield gw_http, ticket_store, audit, mcp_raw_http


@pytest.mark.asyncio
async def test_10_owner_can_read_own_ticket_other_user_gets_403_without_mcp_read(
    token_factory: TokenFactory,
) -> None:
    """Section 10 'Как проверить':
    Two users both have tickets:read. User 1 reads TCK-1001 (own).
    User 2 requests TCK-1001 -> expects 403 and ZERO additional calls to tickets.read.
    """
    async with _mcp_gateway_stack(token_factory) as (gw, store, audit, _):
        tok1 = token_factory.mint_token(
            sub="sub-emp-1",
            username="demo-employee",
            roles=["employee", "tickets:read"],
        )
        tok2 = token_factory.mint_token(
            sub="sub-emp-2",
            username="demo-employee-2",
            roles=["employee", "tickets:read"],
        )

        # User 1 reads their own ticket TCK-1001
        r1 = await gw.post(
            "/v1/tools/execute",
            headers={"Authorization": f"Bearer {tok1}"},
            json={"tool_name": "tickets.read", "arguments": {"ticket_id": "TCK-1001"}},
        )
        assert r1.status_code == 200
        body1 = r1.json()
        assert body1["result"]["ticket_id"] == "TCK-1001"
        assert body1["result"]["owner_alias"] == "demo-employee"
        assert store.stats()["tool_calls"]["tickets.read"] == 1

        # User 2 attempts to read User 1's ticket TCK-1001 -> 403, tickets.read NOT called!
        r2 = await gw.post(
            "/v1/tools/execute",
            headers={"Authorization": f"Bearer {tok2}"},
            json={"tool_name": "tickets.read", "arguments": {"ticket_id": "TCK-1001"}},
        )
        assert r2.status_code == 403
        assert r2.json()["error"]["code"] == "TICKET_ACCESS_DENIED"
        # Proof: MCP tickets.read counter stayed 1 (not called for another user's ticket)
        assert store.stats()["tool_calls"]["tickets.read"] == 1
        assert any(e.reason_code == "TICKET_ACCESS_DENIED" for e in audit.events)


@pytest.mark.asyncio
async def test_10_separate_permissions_and_confirmation_required_for_draft(
    token_factory: TokenFactory,
) -> None:
    async with _mcp_gateway_stack(token_factory) as (gw, store, _, _):
        # Employee without tickets:read cannot read tickets
        tok_no_perm = token_factory.mint_token(
            sub="sub-emp-no-perm",
            username="demo-employee",
            roles=["employee"],
        )
        r_no_perm = await gw.post(
            "/v1/tools/execute",
            headers={"Authorization": f"Bearer {tok_no_perm}"},
            json={"tool_name": "tickets.read", "arguments": {"ticket_id": "TCK-1001"}},
        )
        assert r_no_perm.status_code == 403
        assert r_no_perm.json()["error"]["code"] == "TOOL_PERMISSION_MISSING"

        # Auditor/admin cannot invoke MCP tools even with tickets:read claim
        tok_auditor = token_factory.mint_token(
            sub="sub-aud",
            username="demo-auditor",
            roles=["auditor", "tickets:read"],
        )
        r_aud = await gw.post(
            "/v1/tools/execute",
            headers={"Authorization": f"Bearer {tok_auditor}"},
            json={"tool_name": "tickets.read", "arguments": {"ticket_id": "TCK-1001"}},
        )
        assert r_aud.status_code == 403
        assert r_aud.json()["error"]["code"] == "TOOL_ROLE_FORBIDDEN"

        # Direct execution of tickets.create_draft is denied (requires explicit confirmation)
        tok_draft = token_factory.mint_token(
            sub="sub-emp-1",
            username="demo-employee",
            roles=["employee", "tickets:read", "tickets:draft"],
        )
        r_draft = await gw.post(
            "/v1/tools/execute",
            headers={"Authorization": f"Bearer {tok_draft}"},
            json={
                "tool_name": "tickets.create_draft",
                "arguments": {
                    "title": "Новая заявка",
                    "description": "Описание тестовой заявки",
                    "priority": "low",
                    "category": "software",
                },
            },
        )
        assert r_draft.status_code == 403
        assert r_draft.json()["error"]["code"] == "CONFIRMATION_REQUIRED"
        assert store.stats()["tool_calls"]["tickets.create_draft"] == 0


@pytest.mark.asyncio
async def test_10_strict_schema_rejects_owner_server_url_and_unknown_tool(
    token_factory: TokenFactory,
) -> None:
    async with _mcp_gateway_stack(token_factory) as (gw, store, _, _):
        tok = token_factory.mint_token(
            sub="sub-emp-1",
            username="demo-employee",
            roles=["employee", "tickets:read", "tickets:draft"],
        )
        headers = {"Authorization": f"Bearer {tok}"}

        # Unknown / arbitrary command tool -> 403 TOOL_NOT_ALLOWED
        r_unknown = await gw.post(
            "/v1/tools/execute",
            headers=headers,
            json={"tool_name": "shell.exec", "arguments": {"cmd": "id"}},
        )
        assert r_unknown.status_code == 403
        assert r_unknown.json()["error"]["code"] == "TOOL_NOT_ALLOWED"

        # Injecting server_url in request body -> 422 INVALID_SCHEMA
        r_srv = await gw.post(
            "/v1/tools/execute",
            headers=headers,
            json={
                "tool_name": "tickets.read",
                "server_url": "http://evil.local:9999",
                "arguments": {"ticket_id": "TCK-1001"},
            },
        )
        assert r_srv.status_code == 422

        # Injecting owner field in arguments -> 422 INVALID_TOOL_ARGUMENTS
        r_owner = await gw.post(
            "/v1/tools/execute",
            headers=headers,
            json={
                "tool_name": "tickets.read",
                "arguments": {"ticket_id": "TCK-1001", "owner": "demo-employee-2"},
            },
        )
        assert r_owner.status_code == 422
        assert r_owner.json()["error"]["code"] == "INVALID_TOOL_ARGUMENTS"

        # Invalid ticket_id pattern -> 422 INVALID_TOOL_ARGUMENTS
        r_bad_id = await gw.post(
            "/v1/tools/execute",
            headers=headers,
            json={"tool_name": "tickets.read", "arguments": {"ticket_id": "../etc/passwd"}},
        )
        assert r_bad_id.status_code == 422
        assert store.stats()["tool_calls"]["tickets.read"] == 0


@pytest.mark.asyncio
async def test_10_mcp_service_isolation_and_no_user_token_forwarding(
    token_factory: TokenFactory,
) -> None:
    async with _mcp_gateway_stack(token_factory) as (_gw, _store, _, mcp_raw):
        # Calling MCP server without service token -> 401
        r_unauth = await mcp_raw.get("/internal/stats")
        assert r_unauth.status_code == 401

        # Calling MCP server with wrong service token -> 401
        r_wrong = await mcp_raw.get(
            "/internal/stats",
            headers={"X-MCP-Service-Token": "wrong-token"},
        )
        assert r_wrong.status_code == 401

        # Calling MCP server with a user Authorization Bearer token -> 400 USER_TOKEN_FORBIDDEN
        user_tok = token_factory.mint_token(roles=["employee", "tickets:read"])
        r_user_tok = await mcp_raw.get(
            "/internal/stats",
            headers={
                "X-MCP-Service-Token": TEST_SERVICE_TOKEN,
                "Authorization": f"Bearer {user_tok}",
            },
        )
        assert r_user_tok.status_code == 400
        assert r_user_tok.json()["error"]["code"] == "USER_TOKEN_FORBIDDEN"

        # Valid service token without user Authorization -> 200
        r_ok = await mcp_raw.get(
            "/internal/stats",
            headers={"X-MCP-Service-Token": TEST_SERVICE_TOKEN},
        )
        assert r_ok.status_code == 200

    # Verify docker-compose isolates mcp-tickets on internal network with no published ports
    compose = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
    mcp_svc = compose["services"]["mcp-tickets"]
    assert "ports" not in mcp_svc
    assert mcp_svc["networks"] == ["aisg-model-net"]
    assert compose["networks"]["aisg-model-net"]["internal"] is True
