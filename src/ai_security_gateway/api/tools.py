"""MCP tool execution endpoints controlled strictly by the gateway."""

from __future__ import annotations

import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ai_security_gateway.audit.logger import AuditStore, AuditWriteError
from ai_security_gateway.auth.dependencies import require_authenticated_user
from ai_security_gateway.auth.models import AuthenticatedUser
from ai_security_gateway.errors import GatewayError
from ai_security_gateway.mcp.client import (
    MCPClientProtocol,
    MCPFormatError,
    MCPUnavailableError,
)
from ai_security_gateway.mcp.registry import TicketReadArgs, ToolRegistry
from ai_security_gateway.policy.engine import PolicyEngine

router = APIRouter(prefix="/v1/tools", tags=["mcp-tools"])


class ToolExecuteRequest(BaseModel):
    """Strict request schema for read-only MCP tool execution.

    Forbids server_url, owner, and any unknown fields.
    """

    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)


async def _record_tool_audit(
    audit: AuditStore,
    *,
    request_id: str,
    user_alias: str,
    tool_name: str,
    stage: str,
    decision: str,
    reason_code: str,
    policy_version: str,
    duration_ms: int,
) -> None:
    model_tag = f"mcp:{tool_name}"[:64]
    try:
        await audit.record(
            request_id=request_id,
            user_alias=user_alias,
            model_alias=model_tag,
            stage=stage,
            decision=decision,
            reason_code=reason_code,
            policy_version=policy_version,
            duration_ms=duration_ms,
        )
    except AuditWriteError as exc:
        raise GatewayError(
            status_code=503,
            reason_code="AUDIT_UNAVAILABLE",
            message="Журнал аудита временно недоступен. Операция остановлена.",
        ) from exc


@router.get("")
async def list_registered_tools(
    request: Request,
    user: AuthenticatedUser = Depends(require_authenticated_user),  # noqa: B008
) -> dict[str, Any]:
    """Return tools registered in static configuration that the current user may use."""
    registry: ToolRegistry | None = getattr(request.app.state, "tool_registry", None)
    policy: PolicyEngine = request.app.state.policy_engine
    if registry is None:
        raise GatewayError(
            status_code=503,
            reason_code="MCP_REGISTRY_UNAVAILABLE",
            message="Реестр инструментов недоступен.",
        )

    visible: list[dict[str, Any]] = []
    for name, tool_def in registry.list_tools().items():
        dec = policy.evaluate_tool_access(
            roles=user.roles,
            tool_permissions=user.tool_permissions,
            tool_name=name,
            required_permission=tool_def.required_permission,
        )
        if dec.allowed:
            visible.append(
                {
                    "name": name,
                    "description": tool_def.description,
                    "requires_confirmation": tool_def.requires_confirmation,
                    "read_only": tool_def.read_only,
                }
            )
    return {"server": registry.server_name, "version": registry.version, "tools": visible}


@router.post("/execute")
async def execute_read_only_tool(
    payload: ToolExecuteRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_authenticated_user),  # noqa: B008
) -> dict[str, Any]:
    """Execute a read-only MCP tool after strict policy, schema, and ownership checks."""
    start = time.monotonic()
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
    policy: PolicyEngine = request.app.state.policy_engine
    audit: AuditStore = request.app.state.audit_recorder
    registry: ToolRegistry | None = getattr(request.app.state, "tool_registry", None)
    mcp_client: MCPClientProtocol | None = getattr(request.app.state, "mcp_client", None)

    if registry is None or mcp_client is None:
        raise GatewayError(
            status_code=503,
            reason_code="MCP_UNAVAILABLE",
            message="Сервис инструментов временно недоступен.",
        )

    # 1. Static registry lookup (unknown tools are always rejected)
    tool_def = registry.get_tool(payload.tool_name)
    if tool_def is None:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name="unknown",
            stage="mcp_policy",
            decision="deny",
            reason_code="TOOL_NOT_ALLOWED",
            policy_version=policy.version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=403,
            reason_code="TOOL_NOT_ALLOWED",
            message="Запрошенный инструмент не зарегистрирован и запрещён.",
        )

    # 2. Policy + separate JWT tool permission check
    decision = policy.evaluate_tool_access(
        roles=user.roles,
        tool_permissions=user.tool_permissions,
        tool_name=payload.tool_name,
        required_permission=tool_def.required_permission,
    )
    if not decision.allowed:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=payload.tool_name,
            stage="mcp_policy",
            decision="deny",
            reason_code=decision.reason_code,
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=403,
            reason_code=decision.reason_code,
            message="Недостаточно прав для вызова этого инструмента.",
        )

    # 3. Tools requiring confirmation can NEVER be executed directly
    if tool_def.requires_confirmation or not tool_def.read_only:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=payload.tool_name,
            stage="mcp_policy",
            decision="deny",
            reason_code="CONFIRMATION_REQUIRED",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=403,
            reason_code="CONFIRMATION_REQUIRED",
            message="Действие требует явного подтверждения сотрудника через заявку.",
        )

    # 4. Strict schema validation (extra="forbid" blocks owner/server_url injection)
    try:
        validated = registry.validate_arguments(payload.tool_name, payload.arguments)
    except (ValidationError, KeyError) as exc:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=payload.tool_name,
            stage="mcp_schema",
            decision="deny",
            reason_code="INVALID_TOOL_ARGUMENTS",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=422,
            reason_code="INVALID_TOOL_ARGUMENTS",
            message="Аргументы инструмента не соответствуют строгой схеме.",
        ) from exc

    if not isinstance(validated, TicketReadArgs):
        raise GatewayError(
            status_code=403,
            reason_code="TOOL_NOT_ALLOWED",
            message="Инструмент не поддерживается для прямого выполнения.",
        )

    # 5. Object-level ownership verification BEFORE calling tickets.read
    try:
        owner_alias = await mcp_client.get_ticket_owner(validated.ticket_id)
    except MCPUnavailableError as exc:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=payload.tool_name,
            stage="mcp_call",
            decision="error",
            reason_code="MCP_UNAVAILABLE",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=503,
            reason_code="MCP_UNAVAILABLE",
            message="Сервис инструментов временно недоступен.",
        ) from exc
    except MCPFormatError as exc:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=payload.tool_name,
            stage="mcp_call",
            decision="error",
            reason_code="MCP_INVALID_RESPONSE",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=502,
            reason_code="MCP_INVALID_RESPONSE",
            message="Некорректный ответ сервиса инструментов.",
        ) from exc

    if owner_alias is None:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=payload.tool_name,
            stage="mcp_object_authz",
            decision="deny",
            reason_code="TICKET_NOT_FOUND",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=404,
            reason_code="TICKET_NOT_FOUND",
            message="Заявка не найдена.",
        )

    if owner_alias != user.alias:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=payload.tool_name,
            stage="mcp_object_authz",
            decision="deny",
            reason_code="TICKET_ACCESS_DENIED",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=403,
            reason_code="TICKET_ACCESS_DENIED",
            message="Доступ к чужой заявке запрещён.",
        )

    # 6. Execute MCP tickets.read via official SDK client
    try:
        raw_result = await mcp_client.call_tickets_read(validated.ticket_id)
    except MCPUnavailableError as exc:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=payload.tool_name,
            stage="mcp_call",
            decision="error",
            reason_code="MCP_UNAVAILABLE",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=503,
            reason_code="MCP_UNAVAILABLE",
            message="Сервис инструментов временно недоступен.",
        ) from exc
    except MCPFormatError as exc:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=payload.tool_name,
            stage="mcp_call",
            decision="error",
            reason_code="MCP_INVALID_RESPONSE",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=502,
            reason_code="MCP_INVALID_RESPONSE",
            message="Некорректный ответ сервиса инструментов.",
        ) from exc

    # Defense-in-depth: double-check returned owner matches verified identity
    if raw_result.get("owner_alias") != user.alias:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=payload.tool_name,
            stage="mcp_object_authz",
            decision="deny",
            reason_code="TICKET_ACCESS_DENIED",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=403,
            reason_code="TICKET_ACCESS_DENIED",
            message="Доступ к чужой заявке запрещён.",
        )

    await _record_tool_audit(
        audit,
        request_id=request_id,
        user_alias=user.alias,
        tool_name=payload.tool_name,
        stage="mcp_call",
        decision="allow",
        reason_code="ALLOWED",
        policy_version=decision.policy_version,
        duration_ms=int((time.monotonic() - start) * 1000),
    )

    return {
        "request_id": request_id,
        "tool_name": payload.tool_name,
        "result": raw_result,
    }
