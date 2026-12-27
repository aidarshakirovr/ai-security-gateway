"""In-memory counting model simulator for deterministic security tests."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass

from ai_security_gateway.adapters.base import (
    AdapterRequest,
    AdapterResponse,
    ModelAdapterError,
)


@dataclass(frozen=True)
class RecordedCall:
    request_id: str
    model_alias: str
    messages: tuple[dict[str, str], ...]
    max_tokens: int


class SimulatorAdapter:
    """Counts calls and stores sanitized request payloads strictly in memory."""

    def __init__(
        self,
        responder: Callable[[AdapterRequest], str] | None = None,
        delay_seconds: float = 0.0,
        raise_error: Exception | None = None,
    ) -> None:
        self._responder = responder
        self._delay_seconds = delay_seconds
        self._raise_error = raise_error
        self._calls: list[RecordedCall] = []
        self._healthy: bool = True

    @property
    def call_count(self) -> int:
        return len(self._calls)

    @property
    def calls(self) -> tuple[RecordedCall, ...]:
        return tuple(self._calls)

    def reset(self) -> None:
        self._calls.clear()

    def set_healthy(self, healthy: bool) -> None:
        self._healthy = healthy

    async def health_check(self) -> bool:
        return self._healthy

    async def generate(self, request: AdapterRequest) -> AdapterResponse:
        recorded = RecordedCall(
            request_id=request.request_id,
            model_alias=request.model_alias,
            messages=tuple({"role": m.role, "content": m.content} for m in request.messages),
            max_tokens=request.max_tokens,
        )
        self._calls.append(recorded)

        if self._delay_seconds > 0:
            await asyncio.sleep(self._delay_seconds)

        if self._raise_error is not None:
            raise self._raise_error

        if not self._healthy:
            raise ModelAdapterError("Simulator backend is unavailable")

        if self._responder is not None:
            text = self._responder(request)
        else:
            last_user = next(
                (m.content for m in reversed(request.messages) if m.role == "user"),
                "",
            )
            text = f"echo:{last_user}"

        return AdapterResponse(
            model_alias=request.model_alias,
            content=text,
            finish_reason="stop",
        )
