"""Base protocol and data models for LLM adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class ChatMessagePayload:
    role: str
    content: str


@dataclass(frozen=True)
class AdapterRequest:
    request_id: str
    model_alias: str
    messages: tuple[ChatMessagePayload, ...]
    max_tokens: int = 1024


@dataclass(frozen=True)
class AdapterResponse:
    model_alias: str
    content: str
    finish_reason: str = "stop"
    metadata: dict[str, str] = field(default_factory=dict)


class ModelAdapterError(Exception):
    """Base error raised when calling the model backend fails."""


class ModelAdapterTimeoutError(ModelAdapterError):
    """Raised when the model backend exceeds the configured timeout."""


class ModelAdapterUnavailableError(ModelAdapterError):
    """Raised when the model backend is unreachable or returns an error."""


class ModelAdapterFormatError(ModelAdapterError):
    """Raised when the model backend returns a malformed or disallowed response format."""


class ModelAdapter(Protocol):
    async def generate(self, request: AdapterRequest) -> AdapterResponse:
        ...

    async def health_check(self) -> bool:
        ...
