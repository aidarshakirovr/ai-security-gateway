"""Gateway MCP client using the official Python MCP SDK (Streamable HTTP).

Security properties:
- Connects ONLY to the fixed server URL from gateway configuration (never from client input).
- Authenticates with a dedicated X-MCP-Service-Token (never forwards user JWTs).
- Enforces strict timeouts and maximum response byte/character sizes.
- Translates all transport errors into safe domain exceptions without leaking URLs or ports.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Protocol

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.types import TextContent


class MCPClientError(Exception):
    """Base error for MCP client operations."""


class MCPUnavailableError(MCPClientError):
    """Raised when the local MCP server is unreachable, down, or times out."""


class MCPTimeoutError(MCPUnavailableError):
    """Raised when an MCP call exceeds the configured timeout (uncertain outcome)."""


class MCPFormatError(MCPClientError):
    """Raised when the MCP server returns malformed or oversized data."""


class MCPClientProtocol(Protocol):
    async def health_check(self) -> bool:
        ...

    async def get_ticket_owner(self, ticket_id: str) -> str | None:
        ...

    async def call_tickets_read(self, ticket_id: str) -> dict[str, Any]:
        ...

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
        ...

    async def check_draft_status(self, idempotency_key: str) -> dict[str, Any] | None:
        ...


class MCPTicketsClient:
    """Official-SDK Streamable HTTP client for the isolated local ticket MCP server."""

    def __init__(
        self,
        *,
        base_url: str,
        service_token: str,
        timeout_seconds: float = 10.0,
        max_result_chars: int = 8000,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._service_token = service_token
        self._timeout_seconds = timeout_seconds
        self._max_result_chars = max_result_chars
        self._transport = transport

    def _service_headers(self) -> dict[str, str]:
        # Strictly service-to-service token; never includes user Authorization header.
        return {"X-MCP-Service-Token": self._service_token}

    def _make_http_client(self, *, timeout_seconds: float | None = None) -> httpx.AsyncClient:
        t = timeout_seconds if timeout_seconds is not None else self._timeout_seconds
        return httpx.AsyncClient(
            base_url=self._base_url,
            headers=self._service_headers(),
            timeout=httpx.Timeout(t),
            transport=self._transport,
        )

    async def health_check(self) -> bool:
        try:
            async with self._make_http_client(timeout_seconds=3.0) as client:
                resp = await client.get("/health")
                return resp.status_code == 200
        except Exception:
            return False

    async def get_ticket_owner(self, ticket_id: str) -> str | None:
        """Query ticket owner metadata BEFORE invoking tickets.read."""
        try:
            async with self._make_http_client() as client:
                resp = await client.get(f"/internal/tickets/{ticket_id}/owner")
        except httpx.TimeoutException as exc:
            raise MCPTimeoutError("MCP server timed out") from exc
        except httpx.HTTPError as exc:
            raise MCPUnavailableError("MCP server is unreachable") from exc

        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            raise MCPUnavailableError("MCP server rejected ownership lookup")

        try:
            data = resp.json()
            owner = data.get("owner_alias")
            return str(owner) if isinstance(owner, str) else None
        except (ValueError, TypeError) as exc:
            raise MCPFormatError("Invalid ownership response from MCP server") from exc

    async def _call_tool_raw(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        mcp_url = f"{self._base_url}/mcp"
        try:
            async with asyncio.timeout(self._timeout_seconds):
                async with self._make_http_client() as http_client:
                    async with streamable_http_client(
                        mcp_url,
                        http_client=http_client,
                    ) as (read_stream, write_stream, _):
                        async with ClientSession(read_stream, write_stream) as session:
                            await session.initialize()
                            result = await session.call_tool(tool_name, arguments)
        except TimeoutError as exc:
            raise MCPTimeoutError("MCP tool call timed out") from exc
        except httpx.TimeoutException as exc:
            raise MCPTimeoutError("MCP tool call timed out") from exc
        except Exception as exc:
            raise MCPUnavailableError("MCP server is unavailable") from exc

        if getattr(result, "isError", False):
            raise MCPUnavailableError("MCP tool returned error status")

        text_parts: list[str] = []
        for item in result.content:
            if isinstance(item, TextContent):
                text_parts.append(item.text)

        raw_text = "".join(text_parts)
        if not raw_text:
            raise MCPFormatError("Empty MCP tool response")
        if len(raw_text) > self._max_result_chars:
            raise MCPFormatError("MCP tool response exceeds size limit")

        try:
            parsed = json.loads(raw_text)
        except ValueError as exc:
            raise MCPFormatError("MCP tool response is not valid JSON") from exc

        if not isinstance(parsed, dict):
            raise MCPFormatError("MCP tool response must be a JSON object")
        return parsed

    async def call_tickets_read(self, ticket_id: str) -> dict[str, Any]:
        return await self._call_tool_raw("tickets.read", {"ticket_id": ticket_id})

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
        return await self._call_tool_raw(
            "tickets.create_draft",
            {
                "owner_alias": owner_alias,
                "title": title,
                "description": description,
                "priority": priority,
                "category": category,
                "idempotency_key": idempotency_key,
            },
        )

    async def check_draft_status(self, idempotency_key: str) -> dict[str, Any] | None:
        """Check whether a draft was created for idempotency_key without re-creating."""
        try:
            async with self._make_http_client() as client:
                resp = await client.get(f"/internal/drafts/by-key/{idempotency_key}")
        except httpx.TimeoutException as exc:
            raise MCPTimeoutError("MCP status check timed out") from exc
        except httpx.HTTPError as exc:
            raise MCPUnavailableError("MCP server is unreachable") from exc

        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            raise MCPUnavailableError("MCP status check failed")
        try:
            data = resp.json()
            if not isinstance(data, dict) or not data.get("found"):
                return None
            return data
        except (ValueError, TypeError) as exc:
            raise MCPFormatError("Invalid draft status response") from exc
