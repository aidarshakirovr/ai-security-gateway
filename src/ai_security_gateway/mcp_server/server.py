"""Local MCP server built on the official Python MCP SDK (FastMCP, Streamable HTTP).

Security controls:
- Exposes only two registered tools: tickets.read and tickets.create_draft.
- No shell, filesystem, or arbitrary command execution.
- Service-to-service authentication via X-MCP-Service-Token (constant-time comparison).
- Explicitly rejects forwarded user Authorization headers (defense-in-depth).
- Keeps synthetic ticket store separate from the gateway's PostgreSQL system database.
"""

from __future__ import annotations

import hmac
import os
from dataclasses import asdict
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from ai_security_gateway.mcp_server.store import TicketStore


class ServiceTokenMiddleware:
    """Enforces service-only authentication and forbids forwarded user Bearer tokens."""

    def __init__(self, app: ASGIApp, service_token: str) -> None:
        self._app = app
        self._service_token = service_token

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path == "/health":
            await self._app(scope, receive, send)
            return

        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers", ())
        }

        # Defense-in-depth: never accept forwarded end-user Authorization tokens
        if "authorization" in headers:
            resp = JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "code": "USER_TOKEN_FORBIDDEN",
                        "message": "Пересылка пользовательского токена на MCP-сервер запрещена.",
                    }
                },
            )
            await resp(scope, receive, send)
            return

        provided = headers.get("x-mcp-service-token", "")
        if not self._service_token or not hmac.compare_digest(provided, self._service_token):
            resp = JSONResponse(
                status_code=401,
                content={
                    "error": {
                        "code": "MCP_SERVICE_AUTH_REQUIRED",
                        "message": "Требуется действительный сервисный ключ шлюза.",
                    }
                },
            )
            await resp(scope, receive, send)
            return

        await self._app(scope, receive, send)


def create_mcp_tickets_app(
    *,
    service_token: str | None = None,
    store: TicketStore | None = None,
    data_file: Path | None = None,
) -> tuple[ASGIApp, TicketStore, FastMCP]:
    """Build the authenticated Starlette ASGI app for the local MCP ticket server."""
    token = service_token if service_token is not None else os.environ.get("MCP_SERVICE_TOKEN", "")
    ticket_store = store if store is not None else TicketStore(data_file=data_file)

    mcp = FastMCP(
        name="aisg-tickets-mcp",
        instructions=(
            "Локальный MCP-сервер синтетических заявок. "
            "Только tickets.read и tickets.create_draft."
        ),
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    @mcp.tool(
        name="tickets.read",
        description="Прочитать синтетическую заявку по идентификатору ticket_id.",
    )
    def tickets_read(ticket_id: str) -> dict[str, Any]:
        rec = ticket_store.read_ticket(ticket_id)
        if rec is None:
            return {"found": False, "ticket_id": ticket_id}
        return {"found": True, **asdict(rec)}

    @mcp.tool(
        name="tickets.create_draft",
        description="Идемпотентно создать черновик синтетической заявки.",
    )
    def tickets_create_draft(
        owner_alias: str,
        title: str,
        description: str,
        priority: str,
        category: str,
        idempotency_key: str,
    ) -> dict[str, Any]:
        draft, created_now = ticket_store.create_draft(
            owner_alias=owner_alias,
            title=title,
            description=description,
            priority=priority,
            category=category,
            idempotency_key=idempotency_key,
        )
        return {"created": created_now, **asdict(draft)}

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "aisg-tickets-mcp"})

    @mcp.custom_route("/internal/tickets/{ticket_id}/owner", methods=["GET"])
    async def check_owner(request: Request) -> JSONResponse:
        ticket_id = request.path_params["ticket_id"]
        owner = ticket_store.get_owner(ticket_id)
        if owner is None:
            return JSONResponse(status_code=404, content={"found": False, "ticket_id": ticket_id})
        return JSONResponse({"found": True, "ticket_id": ticket_id, "owner_alias": owner})

    @mcp.custom_route("/internal/drafts/by-key/{idempotency_key}", methods=["GET"])
    async def draft_status(request: Request) -> JSONResponse:
        key = request.path_params["idempotency_key"]
        draft = ticket_store.get_draft_by_idempotency_key(key)
        if draft is None:
            return JSONResponse(status_code=404, content={"found": False})
        return JSONResponse({"found": True, **asdict(draft)})

    @mcp.custom_route("/internal/stats", methods=["GET"])
    async def server_stats(_request: Request) -> JSONResponse:
        return JSONResponse(ticket_store.stats())

    raw_app = mcp.streamable_http_app()
    authed_app: ASGIApp = ServiceTokenMiddleware(raw_app, service_token=token)
    # Expose router attribute so tests can enter lifespan cleanly
    authed_app.raw_app = raw_app  # type: ignore[attr-defined]
    return authed_app, ticket_store, mcp
