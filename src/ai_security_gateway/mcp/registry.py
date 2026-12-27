"""Static MCP tool registry and strict Pydantic argument/result schemas."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

TICKET_ID_RE = re.compile(r"^TCK-[0-9]{4,8}$")


class TicketReadArgs(BaseModel):
    """Strict input schema for tickets.read.

    Forbids owner, server_url, and any unknown fields.
    """

    model_config = ConfigDict(extra="forbid")

    ticket_id: str = Field(min_length=8, max_length=12)

    @field_validator("ticket_id")
    @classmethod
    def validate_ticket_id(cls, value: str) -> str:
        if not TICKET_ID_RE.match(value):
            raise ValueError("Invalid ticket_id format")
        return value


class TicketCreateDraftArgs(BaseModel):
    """Strict input schema for tickets.create_draft.

    Forbids owner, server_url, idempotency_key, and any unknown fields.
    """

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=3, max_length=120)
    description: str = Field(min_length=5, max_length=1000)
    priority: Literal["low", "medium", "high"]
    category: Literal["access", "hardware", "software", "security"]


class TicketReadResult(BaseModel):
    """Strict output schema for tickets.read returned by the MCP server."""

    model_config = ConfigDict(extra="forbid")

    found: bool
    ticket_id: str = Field(min_length=8, max_length=12)
    owner_alias: str | None = Field(default=None, max_length=128)
    title: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    status: str | None = Field(default=None, max_length=32)
    priority: str | None = Field(default=None, max_length=16)
    category: str | None = Field(default=None, max_length=32)
    created_at_utc: str | None = Field(default=None, max_length=64)


class DraftCreateResult(BaseModel):
    """Strict output schema for tickets.create_draft returned by the MCP server."""

    model_config = ConfigDict(extra="forbid")

    created: bool
    draft_id: str = Field(min_length=4, max_length=32)
    owner_alias: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(min_length=5, max_length=2000)
    priority: Literal["low", "medium", "high"]
    category: Literal["access", "hardware", "software", "security"]
    idempotency_key: str = Field(min_length=8, max_length=128)
    created_at_utc: str = Field(min_length=10, max_length=64)


TOOL_ARG_SCHEMAS: dict[str, type[BaseModel]] = {
    "tickets.read": TicketReadArgs,
    "tickets.create_draft": TicketCreateDraftArgs,
}


class ToolDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: str
    required_permission: str
    requires_confirmation: bool
    read_only: bool
    arguments_schema: dict[str, Any]


class ToolRegistryDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str
    server_name: str
    tools: dict[str, ToolDefinition]


class ToolRegistry:
    """Loaded static registry of permitted MCP tools."""

    def __init__(self, document: ToolRegistryDocument) -> None:
        self._document = document

    @classmethod
    def from_yaml_file(cls, path: Path) -> ToolRegistry:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        doc = ToolRegistryDocument.model_validate(raw)
        return cls(doc)

    @property
    def version(self) -> str:
        return self._document.version

    @property
    def server_name(self) -> str:
        return self._document.server_name

    def get_tool(self, tool_name: str) -> ToolDefinition | None:
        return self._document.tools.get(tool_name)

    def list_tools(self) -> dict[str, ToolDefinition]:
        return dict(self._document.tools)

    def validate_arguments(self, tool_name: str, arguments: dict[str, Any]) -> BaseModel:
        schema_cls = TOOL_ARG_SCHEMAS.get(tool_name)
        if schema_cls is None:
            raise KeyError(f"Unknown tool: {tool_name}")
        return schema_cls.model_validate(arguments)
