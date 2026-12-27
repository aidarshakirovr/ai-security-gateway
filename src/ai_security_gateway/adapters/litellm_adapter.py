"""LiteLLM HTTP adapter with fixed local model alias and strict timeout/concurrency control."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from ai_security_gateway.adapters.base import (
    AdapterRequest,
    AdapterResponse,
    ModelAdapterFormatError,
    ModelAdapterTimeoutError,
    ModelAdapterUnavailableError,
)


class LiteLLMAdapter:
    """Calls a fixed internal LiteLLM endpoint for the allowed local alias only.

    Never accepts upstream URLs, API keys, or fallback routes from client requests.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        allowed_alias: str = "local-chat",
        timeout_seconds: float = 30.0,
        max_concurrency: int = 4,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._allowed_alias = allowed_alias
        self._timeout = httpx.Timeout(timeout_seconds)
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._transport = transport

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        return headers

    async def health_check(self) -> bool:
        try:
            async with httpx.AsyncClient(
                base_url=self._base_url,
                timeout=httpx.Timeout(3.0),
                transport=self._transport,
            ) as client:
                resp = await client.get("/health/liveliness", headers=self._headers())
                return resp.status_code == 200
        except httpx.HTTPError:
            return False

    async def generate(self, request: AdapterRequest) -> AdapterResponse:
        if request.model_alias != self._allowed_alias:
            raise ModelAdapterUnavailableError("Requested model alias is not routed locally")

        payload: dict[str, Any] = {
            "model": self._allowed_alias,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "stream": False,
            "max_tokens": request.max_tokens,
        }

        async with self._semaphore:
            try:
                async with httpx.AsyncClient(
                    base_url=self._base_url,
                    timeout=self._timeout,
                    transport=self._transport,
                ) as client:
                    resp = await client.post(
                        "/v1/chat/completions",
                        json=payload,
                        headers=self._headers(),
                    )
            except httpx.TimeoutException as exc:
                raise ModelAdapterTimeoutError("Model backend timed out") from exc
            except httpx.HTTPError as exc:
                raise ModelAdapterUnavailableError("Model backend is unreachable") from exc

        if resp.status_code != 200:
            raise ModelAdapterUnavailableError(
                f"Model backend returned non-OK status ({resp.status_code})"
            )

        try:
            data = resp.json()
            choices = data["choices"]
            first = choices[0]
            content = first["message"]["content"]
            finish_reason = str(first.get("finish_reason", "stop"))
            if not isinstance(content, str):
                raise ValueError("Invalid content type")
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ModelAdapterFormatError(
                "Model backend returned invalid response format"
            ) from exc

        return AdapterResponse(
            model_alias=self._allowed_alias,
            content=content,
            finish_reason=finish_reason,
        )
