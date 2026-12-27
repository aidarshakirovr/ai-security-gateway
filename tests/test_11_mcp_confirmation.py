"""Section 11 tests: proposal, preview/cancel, consent binding, re-authz, idempotency, wiping."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest

from ai_security_gateway.audit.logger import AuditRecorder
from ai_security_gateway.config import Settings
from ai_security_gateway.main import create_app
from ai_security_gateway.mcp.client import MCPTicketsClient, MCPTimeoutError
from ai_security_gateway.mcp.proposals import InMemoryProposalStore
from ai_security_gateway.mcp.registry import ToolRegistry
from ai_security_gateway.mcp_server.server import create_mcp_tickets_app
from ai_security_gateway.mcp_server.store import TicketStore
from ai_security_gateway.policy.engine import PolicyEngine
from tests.conftest import TokenFactory

TEST_SERVICE_TOKEN = "mcp-test-service-token-section11"  # noqa: S105


@asynccontextmanager
async def _confirm_stack(
    token_factory: TokenFactory,
    *,
    ttl_seconds: int = 300,
    custom_mcp_client: Any = None,
) -> AsyncIterator[
    tuple[httpx.AsyncClient, TicketStore, InMemoryProposalStore, AuditRecorder, PolicyEngine]
]:
    mcp_app, ticket_store, _ = create_mcp_tickets_app(service_token=TEST_SERVICE_TOKEN)
    raw_app = mcp_app.raw_app  # type: ignore[attr-defined]
    async with raw_app.router.lifespan_context(raw_app):
        mcp_transport = httpx.ASGITransport(app=mcp_app)
        mcp_client = custom_mcp_client or MCPTicketsClient(
            base_url="http://mcp-tickets.internal:8100",
            service_token=TEST_SERVICE_TOKEN,
            timeout_seconds=5.0,
            transport=mcp_transport,
        )
        proposal_store = InMemoryProposalStore()
        audit = AuditRecorder()
        policy = PolicyEngine.from_yaml_file(Path("config/policies/default_policy.yaml"))
        app = create_app(
            settings=Settings(
                model_adapter="simulator",
                mcp_proposal_ttl_seconds=ttl_seconds,
            ),
            jwks_client=token_factory.make_verifier(),
            policy_engine=policy,
            tool_registry=ToolRegistry.from_yaml_file(Path("config/mcp/tools.yaml")),
            mcp_client=mcp_client,
            proposal_store=proposal_store,
            audit_recorder=audit,
        )
        gw_transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=gw_transport, base_url="http://gateway.test"
        ) as gw_http:
            yield gw_http, ticket_store, proposal_store, audit, policy


@pytest.mark.asyncio
async def test_11_concurrent_double_confirmation_creates_exactly_one_draft(
    token_factory: TokenFactory,
) -> None:
    """Section 11 'Как проверить':
    Send two confirmations simultaneously -> exactly ONE draft is created, second gets 409.
    Temporary arguments are wiped after completion and absent from audit log.
    """
    async with _confirm_stack(token_factory) as (gw, store, pstore, audit, _policy):
        tok = token_factory.mint_token(
            sub="sub-emp-1",
            username="demo-employee",
            roles=["employee", "tickets:read", "tickets:draft"],
        )
        headers = {"Authorization": f"Bearer {tok}"}

        # 1. Create proposal with PII in description -> sanitized before storing
        r_prop = await gw.post(
            "/v1/tools/proposals",
            headers=headers,
            json={
                "tool_name": "tickets.create_draft",
                "arguments": {
                    "title": "Проблема с доступом к стенду",
                    "description": "Почта ivan@demo.invalid и телефон +7 999 111-22-33",
                    "priority": "medium",
                    "category": "access",
                },
            },
        )
        assert r_prop.status_code == 201
        prop_body = r_prop.json()
        prop_id = prop_body["proposal_id"]
        assert prop_id.startswith("prop_")
        assert prop_body["sanitized_arguments"]["description"] == (
            "Почта [EMAIL] и телефон [PHONE]"
        )
        assert "consequences" in prop_body

        # 2. Send two concurrent confirmations at the exact same time
        r_a, r_b = await asyncio.gather(
            gw.post(f"/v1/tools/proposals/{prop_id}/confirm", headers=headers, json={}),
            gw.post(f"/v1/tools/proposals/{prop_id}/confirm", headers=headers, json={}),
        )
        statuses = sorted([r_a.status_code, r_b.status_code])
        assert statuses == [200, 409]

        # Exactly ONE draft created on MCP server
        assert store.stats()["draft_count"] == 1
        assert store.stats()["tool_calls"]["tickets.create_draft"] == 1

        # Temporary arguments wiped from proposal store
        stored = await pstore.get_proposal(prop_id)
        assert stored is not None
        assert stored.status == "completed"
        assert stored.sanitized_arguments is None

        # Permanent audit log contains NO arguments or ticket text
        for ev in audit.events:
            joined = f"{ev.request_id} {ev.user_alias} {ev.model_alias} {ev.reason_code}"
            assert "ivan@demo.invalid" not in joined
            assert "Проблема с доступом" not in joined


@pytest.mark.asyncio
async def test_11_foreign_cancelled_expired_and_tampered_confirmations_create_nothing(
    token_factory: TokenFactory,
) -> None:
    """Section 11 'Как проверить':
    Confirming another user's, cancelled, expired, or argument-tampered proposal creates 0 drafts.
    """
    async with _confirm_stack(token_factory, ttl_seconds=5) as (gw, store, pstore, _, _):
        tok1 = token_factory.mint_token(
            sub="sub-emp-1",
            username="demo-employee",
            roles=["employee", "tickets:read", "tickets:draft"],
        )
        tok2 = token_factory.mint_token(
            sub="sub-emp-2",
            username="demo-employee-2",
            roles=["employee", "tickets:read", "tickets:draft"],
        )
        h1 = {"Authorization": f"Bearer {tok1}"}
        h2 = {"Authorization": f"Bearer {tok2}"}

        # Create proposal 1 as user 1
        r1 = await gw.post(
            "/v1/tools/proposals",
            headers=h1,
            json={
                "tool_name": "tickets.create_draft",
                "arguments": {
                    "title": "Заявка 1",
                    "description": "Описание первой заявки",
                    "priority": "low",
                    "category": "software",
                },
            },
        )
        assert r1.status_code == 201
        prop1 = r1.json()["proposal_id"]

        # User 2 cannot read or confirm user 1's proposal -> 403
        r_foreign_get = await gw.get(f"/v1/tools/proposals/{prop1}", headers=h2)
        assert r_foreign_get.status_code == 403
        r_foreign_confirm = await gw.post(
            f"/v1/tools/proposals/{prop1}/confirm", headers=h2, json={}
        )
        assert r_foreign_confirm.status_code == 403
        assert r_foreign_confirm.json()["error"]["code"] == "PROPOSAL_OWNER_MISMATCH"

        # Tampering with arguments on confirm -> 422 INVALID_SCHEMA
        r_tamper = await gw.post(
            f"/v1/tools/proposals/{prop1}/confirm",
            headers=h1,
            json={"confirm": True, "arguments": {"title": "Изменённый заголовок"}},
        )
        assert r_tamper.status_code == 422

        # User 1 cancels proposal 1 -> arguments wiped; subsequent confirm returns 409
        r_cancel = await gw.post(f"/v1/tools/proposals/{prop1}/cancel", headers=h1)
        assert r_cancel.status_code == 200
        assert (await pstore.get_proposal(prop1)).sanitized_arguments is None  # type: ignore[union-attr]
        r_confirm_cancelled = await gw.post(
            f"/v1/tools/proposals/{prop1}/confirm", headers=h1, json={}
        )
        assert r_confirm_cancelled.status_code == 409
        assert r_confirm_cancelled.json()["error"]["code"] == "PROPOSAL_CANCELLED"

        # Create proposal 2 and force-expire it -> confirm returns 410, arguments wiped
        r2 = await gw.post(
            "/v1/tools/proposals",
            headers=h1,
            json={
                "tool_name": "tickets.create_draft",
                "arguments": {
                    "title": "Заявка 2",
                    "description": "Описание второй заявки",
                    "priority": "high",
                    "category": "security",
                },
            },
        )
        prop2 = r2.json()["proposal_id"]
        # Force expires_at_utc into the past
        stored2 = await pstore.get_proposal(prop2)
        assert stored2 is not None
        from datetime import UTC, datetime, timedelta

        stored2.expires_at_utc = datetime.now(UTC) - timedelta(seconds=10)
        r_confirm_exp = await gw.post(
            f"/v1/tools/proposals/{prop2}/confirm", headers=h1, json={}
        )
        assert r_confirm_exp.status_code == 410
        assert r_confirm_exp.json()["error"]["code"] == "PROPOSAL_EXPIRED"
        assert stored2.sanitized_arguments is None

        # ZERO drafts created across all invalid attempts
        assert store.stats()["draft_count"] == 0
        assert store.stats()["tool_calls"]["tickets.create_draft"] == 0


@pytest.mark.asyncio
async def test_11_revoked_permission_on_confirm_is_rejected(
    token_factory: TokenFactory,
) -> None:
    """If tickets:draft permission is revoked between proposal and confirm -> 403, 0 drafts."""
    async with _confirm_stack(token_factory) as (gw, store, pstore, _, _):
        tok_with = token_factory.mint_token(
            sub="sub-emp-1",
            username="demo-employee",
            roles=["employee", "tickets:read", "tickets:draft"],
        )
        tok_revoked = token_factory.mint_token(
            sub="sub-emp-1",
            username="demo-employee",
            roles=["employee", "tickets:read"],
        )
        r_prop = await gw.post(
            "/v1/tools/proposals",
            headers={"Authorization": f"Bearer {tok_with}"},
            json={
                "tool_name": "tickets.create_draft",
                "arguments": {
                    "title": "Заявка до отзыва",
                    "description": "Описание тестовой заявки",
                    "priority": "low",
                    "category": "hardware",
                },
            },
        )
        prop_id = r_prop.json()["proposal_id"]

        r_conf = await gw.post(
            f"/v1/tools/proposals/{prop_id}/confirm",
            headers={"Authorization": f"Bearer {tok_revoked}"},
            json={},
        )
        assert r_conf.status_code == 403
        assert r_conf.json()["error"]["code"] == "TOOL_PERMISSION_MISSING"
        assert store.stats()["draft_count"] == 0
        assert (await pstore.get_proposal(prop_id)).sanitized_arguments is None  # type: ignore[union-attr]


@pytest.mark.asyncio
async def test_11_uncertain_timeout_recovers_via_status_check_without_duplicate_create(
    token_factory: TokenFactory,
) -> None:
    """When create_draft times out after server created the draft, gateway checks status
    by idempotency_key instead of calling create_draft a second time.
    """
    store = TicketStore()

    class FlakyTimeoutMCPClient:
        def __init__(self) -> None:
            self.create_attempts = 0
            self.status_checks = 0

        async def health_check(self) -> bool:
            return True

        async def get_ticket_owner(self, ticket_id: str) -> str | None:
            return store.get_owner(ticket_id)

        async def call_tickets_read(self, ticket_id: str) -> dict[str, Any]:
            return {}

        async def call_tickets_create_draft(
            self,
            *,
            owner_alias: str,
            title: str,
            description: str,
            priority: str,
            category: str,
            idempotency_key: str,
        ) -> dict[str, Any]:
            self.create_attempts += 1
            # Simulate server creating the draft right before network timeout
            store.create_draft(
                owner_alias=owner_alias,
                title=title,
                description=description,
                priority=priority,
                category=category,
                idempotency_key=idempotency_key,
            )
            raise MCPTimeoutError("Simulated post-write timeout")

        async def check_draft_status(self, idempotency_key: str) -> dict[str, Any] | None:
            self.status_checks += 1
            d = store.get_draft_by_idempotency_key(idempotency_key)
            if d is None:
                return None
            return {
                "found": True,
                "draft_id": d.draft_id,
                "owner_alias": d.owner_alias,
                "title": d.title,
                "description": d.description,
                "priority": d.priority,
                "category": d.category,
                "idempotency_key": d.idempotency_key,
                "created_at_utc": d.created_at_utc,
            }

    flaky = FlakyTimeoutMCPClient()
    async with _confirm_stack(token_factory, custom_mcp_client=flaky) as (gw, _, pstore, _, _):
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
                    "title": "Проверка восстановления",
                    "description": "Симуляция тайм-аута после записи",
                    "priority": "medium",
                    "category": "software",
                },
            },
        )
        prop_id = r_prop.json()["proposal_id"]

        r_conf = await gw.post(
            f"/v1/tools/proposals/{prop_id}/confirm", headers=headers, json={}
        )
        assert r_conf.status_code == 200
        assert r_conf.json()["result"]["draft_id"] == "DRF-0001"
        assert flaky.create_attempts == 1
        assert flaky.status_checks == 1
        assert store.stats()["draft_count"] == 1
        assert (await pstore.get_proposal(prop_id)).sanitized_arguments is None  # type: ignore[union-attr]
