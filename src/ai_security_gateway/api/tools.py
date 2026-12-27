"""MCP tool execution and human-in-the-loop confirmation endpoints."""

from __future__ import annotations

import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ai_security_gateway.audit.logger import AuditStore, AuditWriteError
from ai_security_gateway.auth.dependencies import require_authenticated_user
from ai_security_gateway.auth.models import AuthenticatedUser
from ai_security_gateway.config import Settings
from ai_security_gateway.errors import GatewayError
from ai_security_gateway.mcp.client import (
    MCPClientProtocol,
    MCPFormatError,
    MCPTimeoutError,
    MCPUnavailableError,
)
from ai_security_gateway.mcp.proposals import ProposalStore, ToolProposal
from ai_security_gateway.mcp.registry import (
    TicketCreateDraftArgs,
    TicketReadArgs,
    ToolRegistry,
)
from ai_security_gateway.policy.engine import PolicyEngine
from ai_security_gateway.security.normalize import AmbiguousNormalizationError
from ai_security_gateway.security.pii import mask_pii
from ai_security_gateway.security.secrets import (
    SecretInspector,
    SecretInspectorError,
    SecretRulesNotLoadedError,
)

router = APIRouter(prefix="/v1/tools", tags=["mcp-tools"])


class ToolExecuteRequest(BaseModel):
    """Strict request schema for read-only MCP tool execution."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolProposalCreateRequest(BaseModel):
    """Strict request schema for proposing a confirmation-gated MCP action."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolProposalConfirmRequest(BaseModel):
    """Strict confirmation body: forbids modifying arguments on confirm."""

    model_config = ConfigDict(extra="forbid")

    confirm: bool = True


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


def _sanitize_draft_arguments(
    *,
    args: TicketCreateDraftArgs,
    policy: PolicyEngine,
    inspector: SecretInspector,
) -> dict[str, Any]:
    """Run secret blocking and PII masking on draft text fields before storing proposal."""
    sec_cfg = policy.document.security
    text_pairs = [("title", args.title), ("description", args.description)]

    if sec_cfg.block_secrets:
        try:
            hits = inspector.detect_across_messages(text_pairs)
        except (SecretRulesNotLoadedError, SecretInspectorError) as exc:
            raise GatewayError(
                status_code=503,
                reason_code="SECURITY_INSPECTOR_UNAVAILABLE",
                message="Проверка безопасности временно недоступна. Операция остановлена.",
            ) from exc
        if hits:
            raise GatewayError(
                status_code=403,
                reason_code="SECRET_DETECTED",
                message=(
                    f"Предложение заблокировано: обнаружен возможный секрет "
                    f"(категория: {hits[0].user_label_ru})."
                ),
            )

    clean_title = args.title
    clean_desc = args.description
    if sec_cfg.mask_pii:
        allowed_cats = frozenset(sec_cfg.allowed_pii_categories)
        try:
            clean_title = mask_pii(clean_title, allowed_categories=allowed_cats).masked_text
            clean_desc = mask_pii(clean_desc, allowed_categories=allowed_cats).masked_text
        except AmbiguousNormalizationError as exc:
            raise GatewayError(
                status_code=403,
                reason_code="AMBIGUOUS_PII_MASKING",
                message="Не удалось однозначно обезличить персональные данные в параметрах.",
            ) from exc

    return {
        "title": clean_title,
        "description": clean_desc,
        "priority": args.priority,
        "category": args.category,
    }


def _proposal_preview_dict(proposal: ToolProposal) -> dict[str, Any]:
    return {
        "proposal_id": proposal.proposal_id,
        "tool_name": proposal.tool_name,
        "status": proposal.status,
        "sanitized_arguments": proposal.sanitized_arguments,
        "arguments_hash": proposal.arguments_hash,
        "policy_version": proposal.policy_version,
        "expires_at_utc": proposal.expires_at_utc.isoformat().replace("+00:00", "Z"),
        "result_reference": proposal.result_reference,
        "consequences": (
            "Будет создан черновик синтетической заявки от вашего имени с указанными "
            "очищенными параметрами. Вы можете подтвердить или отменить "
            "действие до истечения срока."
        ),
    }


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


@router.post("/proposals", status_code=201)
async def create_tool_proposal(
    payload: ToolProposalCreateRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_authenticated_user),  # noqa: B008
) -> dict[str, Any]:
    """Create a short-lived confirmation proposal for tickets.create_draft."""
    start = time.monotonic()
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
    settings: Settings = request.app.state.settings
    policy: PolicyEngine = request.app.state.policy_engine
    audit: AuditStore = request.app.state.audit_recorder
    registry: ToolRegistry | None = getattr(request.app.state, "tool_registry", None)
    proposal_store: ProposalStore = request.app.state.proposal_store
    inspector: SecretInspector = request.app.state.security_inspector

    if registry is None:
        raise GatewayError(
            status_code=503,
            reason_code="MCP_UNAVAILABLE",
            message="Сервис инструментов временно недоступен.",
        )

    tool_def = registry.get_tool(payload.tool_name)
    if tool_def is None or not tool_def.requires_confirmation:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name="unknown" if tool_def is None else payload.tool_name,
            stage="mcp_proposal",
            decision="deny",
            reason_code="TOOL_NOT_ALLOWED",
            policy_version=policy.version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=403,
            reason_code="TOOL_NOT_ALLOWED",
            message="Инструмент не поддерживает создание заявки на подтверждение.",
        )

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
            stage="mcp_proposal",
            decision="deny",
            reason_code=decision.reason_code,
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=403,
            reason_code=decision.reason_code,
            message="Недостаточно прав для создания предложения этого действия.",
        )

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
            message="Параметры черновика не соответствуют строгой схеме.",
        ) from exc

    if not isinstance(validated, TicketCreateDraftArgs):
        raise GatewayError(
            status_code=403,
            reason_code="TOOL_NOT_ALLOWED",
            message="Неподдерживаемый инструмент предложения.",
        )

    try:
        sanitized_args = _sanitize_draft_arguments(
            args=validated,
            policy=policy,
            inspector=inspector,
        )
    except GatewayError as exc:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=payload.tool_name,
            stage="mcp_proposal",
            decision="error" if exc.status_code >= 500 else "deny",
            reason_code=exc.reason_code,
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise

    proposal = await proposal_store.create_proposal(
        user_subject=user.subject,
        user_alias=user.alias,
        tool_name=payload.tool_name,
        sanitized_arguments=sanitized_args,
        policy_version=decision.policy_version,
        ttl_seconds=settings.mcp_proposal_ttl_seconds,
    )

    await _record_tool_audit(
        audit,
        request_id=request_id,
        user_alias=user.alias,
        tool_name=payload.tool_name,
        stage="mcp_proposal",
        decision="allow",
        reason_code="PROPOSAL_CREATED",
        policy_version=decision.policy_version,
        duration_ms=int((time.monotonic() - start) * 1000),
    )

    return _proposal_preview_dict(proposal)


@router.get("/proposals/{proposal_id}")
async def get_tool_proposal(
    proposal_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(require_authenticated_user),  # noqa: B008
) -> dict[str, Any]:
    """Return proposal preview/status strictly to its owning user."""
    proposal_store: ProposalStore = request.app.state.proposal_store
    proposal = await proposal_store.get_proposal(proposal_id)
    if proposal is None:
        raise GatewayError(
            status_code=404,
            reason_code="PROPOSAL_NOT_FOUND",
            message="Заявка на подтверждение не найдена.",
        )
    if proposal.user_subject != user.subject:
        raise GatewayError(
            status_code=403,
            reason_code="PROPOSAL_OWNER_MISMATCH",
            message="Доступ к чужой заявке на подтверждение запрещён.",
        )
    return _proposal_preview_dict(proposal)


@router.post("/proposals/{proposal_id}/cancel")
async def cancel_tool_proposal(
    proposal_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(require_authenticated_user),  # noqa: B008
) -> dict[str, Any]:
    """Cancel a pending proposal and immediately wipe its temporary arguments."""
    start = time.monotonic()
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
    policy: PolicyEngine = request.app.state.policy_engine
    audit: AuditStore = request.app.state.audit_recorder
    proposal_store: ProposalStore = request.app.state.proposal_store

    res = await proposal_store.cancel_proposal(
        proposal_id=proposal_id,
        user_subject=user.subject,
    )
    if res.outcome == "not_found":
        raise GatewayError(
            status_code=404,
            reason_code="PROPOSAL_NOT_FOUND",
            message="Заявка на подтверждение не найдена.",
        )
    if res.outcome == "owner_mismatch":
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name="tickets.create_draft",
            stage="mcp_confirm",
            decision="deny",
            reason_code="PROPOSAL_OWNER_MISMATCH",
            policy_version=policy.version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=403,
            reason_code="PROPOSAL_OWNER_MISMATCH",
            message="Отменить можно только собственную заявку на подтверждение.",
        )
    if res.outcome == "expired":
        raise GatewayError(
            status_code=410,
            reason_code="PROPOSAL_EXPIRED",
            message="Срок действия заявки на подтверждение истёк.",
        )
    if res.outcome in ("cancelled", "already_used"):
        raise GatewayError(
            status_code=409,
            reason_code="PROPOSAL_NOT_PENDING",
            message="Заявка на подтверждение уже завершена или отменена.",
        )

    assert res.proposal is not None
    await _record_tool_audit(
        audit,
        request_id=request_id,
        user_alias=user.alias,
        tool_name=res.proposal.tool_name,
        stage="mcp_confirm",
        decision="allow",
        reason_code="PROPOSAL_CANCELLED",
        policy_version=policy.version,
        duration_ms=int((time.monotonic() - start) * 1000),
    )
    return _proposal_preview_dict(res.proposal)


@router.post("/proposals/{proposal_id}/confirm")
async def confirm_tool_proposal(
    proposal_id: str,
    payload: ToolProposalConfirmRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_authenticated_user),  # noqa: B008
) -> dict[str, Any]:
    """Explicitly confirm and atomically execute a previously proposed MCP action."""
    start = time.monotonic()
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
    policy: PolicyEngine = request.app.state.policy_engine
    audit: AuditStore = request.app.state.audit_recorder
    registry: ToolRegistry | None = getattr(request.app.state, "tool_registry", None)
    mcp_client: MCPClientProtocol | None = getattr(request.app.state, "mcp_client", None)
    proposal_store: ProposalStore = request.app.state.proposal_store

    if not payload.confirm:
        raise GatewayError(
            status_code=422,
            reason_code="EXPLICIT_CONFIRM_REQUIRED",
            message="Для исполнения действия требуется явное подтверждение (confirm=true).",
        )

    if registry is None or mcp_client is None:
        raise GatewayError(
            status_code=503,
            reason_code="MCP_UNAVAILABLE",
            message="Сервис инструментов временно недоступен.",
        )

    # Peek proposal to verify tool and re-check CURRENT permissions BEFORE claiming
    existing = await proposal_store.get_proposal(proposal_id)
    if existing is None:
        raise GatewayError(
            status_code=404,
            reason_code="PROPOSAL_NOT_FOUND",
            message="Заявка на подтверждение не найдена.",
        )

    if existing.user_subject != user.subject:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=existing.tool_name,
            stage="mcp_confirm",
            decision="deny",
            reason_code="PROPOSAL_OWNER_MISMATCH",
            policy_version=policy.version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=403,
            reason_code="PROPOSAL_OWNER_MISMATCH",
            message="Нельзя подтвердить чужую заявку.",
        )

    # Re-verify current tool registry & live policy/permissions (handles revocation & policy change)
    tool_def = registry.get_tool(existing.tool_name)
    if tool_def is None:
        await proposal_store.mark_terminal(proposal_id=proposal_id, status="rejected")
        raise GatewayError(
            status_code=403,
            reason_code="TOOL_NOT_ALLOWED",
            message="Инструмент больше не разрешён.",
        )

    decision = policy.evaluate_tool_access(
        roles=user.roles,
        tool_permissions=user.tool_permissions,
        tool_name=existing.tool_name,
        required_permission=tool_def.required_permission,
    )
    if not decision.allowed:
        await proposal_store.mark_terminal(proposal_id=proposal_id, status="rejected")
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=existing.tool_name,
            stage="mcp_confirm",
            decision="deny",
            reason_code=decision.reason_code,
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=403,
            reason_code=decision.reason_code,
            message="Права на выполнение этого действия отозваны или изменены.",
        )

    # Atomic pending -> executing claim (binds policy_version and prevents double execution)
    claim = await proposal_store.atomic_claim_for_execution(
        proposal_id=proposal_id,
        user_subject=user.subject,
        expected_policy_version=decision.policy_version,
    )

    if claim.outcome == "not_found":
        raise GatewayError(
            status_code=404,
            reason_code="PROPOSAL_NOT_FOUND",
            message="Заявка на подтверждение не найдена.",
        )
    if claim.outcome == "owner_mismatch":
        raise GatewayError(
            status_code=403,
            reason_code="PROPOSAL_OWNER_MISMATCH",
            message="Нельзя подтвердить чужую заявку.",
        )
    if claim.outcome == "expired":
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=existing.tool_name,
            stage="mcp_confirm",
            decision="deny",
            reason_code="PROPOSAL_EXPIRED",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=410,
            reason_code="PROPOSAL_EXPIRED",
            message="Срок действия заявки на подтверждение истёк. Создайте новое предложение.",
        )
    if claim.outcome == "cancelled":
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=existing.tool_name,
            stage="mcp_confirm",
            decision="deny",
            reason_code="PROPOSAL_CANCELLED",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=409,
            reason_code="PROPOSAL_CANCELLED",
            message="Заявка на подтверждение была отменена.",
        )
    if claim.outcome == "policy_mismatch":
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=existing.tool_name,
            stage="mcp_confirm",
            decision="deny",
            reason_code="POLICY_VERSION_CHANGED",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=403,
            reason_code="POLICY_VERSION_CHANGED",
            message=(
                "Политика безопасности изменилась после создания предложения. "
                "Нужна новая заявка."
            ),
        )
    if claim.outcome != "claimed" or claim.proposal is None:
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=existing.tool_name,
            stage="mcp_confirm",
            decision="deny",
            reason_code="PROPOSAL_ALREADY_USED",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=409,
            reason_code="PROPOSAL_ALREADY_USED",
            message="Заявка на подтверждение уже исполняется или была использована.",
        )

    claimed = claim.proposal
    args = claimed.sanitized_arguments or {}

    # Execute idempotent MCP call; on uncertain timeout, check status WITHOUT re-creating
    raw_result: dict[str, Any] | None = None
    try:
        raw_result = await mcp_client.call_tickets_create_draft(
            owner_alias=user.alias,
            title=str(args["title"]),
            description=str(args["description"]),
            priority=str(args["priority"]),
            category=str(args["category"]),
            idempotency_key=claimed.idempotency_key,
        )
    except MCPTimeoutError as exc:
        # Uncertain outcome: query status by idempotency_key without calling create_draft again
        try:
            recovered = await mcp_client.check_draft_status(claimed.idempotency_key)
        except Exception:
            recovered = None

        if recovered is not None:
            raw_result = {
                "created": True,
                "draft_id": recovered["draft_id"],
                "owner_alias": recovered["owner_alias"],
                "title": recovered["title"],
                "description": recovered["description"],
                "priority": recovered["priority"],
                "category": recovered["category"],
                "idempotency_key": recovered["idempotency_key"],
                "created_at_utc": recovered["created_at_utc"],
            }
        else:
            await proposal_store.mark_terminal(proposal_id=proposal_id, status="failed")
            await _record_tool_audit(
                audit,
                request_id=request_id,
                user_alias=user.alias,
                tool_name=claimed.tool_name,
                stage="mcp_call",
                decision="error",
                reason_code="MCP_TIMEOUT",
                policy_version=decision.policy_version,
                duration_ms=int((time.monotonic() - start) * 1000),
            )
            raise GatewayError(
                status_code=503,
                reason_code="MCP_UNAVAILABLE",
                message=(
                    "Сервис инструментов не ответил вовремя. "
                    "Повторное создание не выполнялось."
                ),
            ) from exc
    except MCPUnavailableError as exc:
        await proposal_store.mark_terminal(proposal_id=proposal_id, status="failed")
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=claimed.tool_name,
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
        await proposal_store.mark_terminal(proposal_id=proposal_id, status="failed")
        await _record_tool_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            tool_name=claimed.tool_name,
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

    draft_id = str(raw_result.get("draft_id", ""))
    # Immediately wipe temporary arguments upon completion
    await proposal_store.mark_terminal(
        proposal_id=proposal_id,
        status="completed",
        result_reference=draft_id or None,
    )

    # Permanent audit stores only request_id, user_alias, tool, decision, reason_code (no arguments)
    await _record_tool_audit(
        audit,
        request_id=request_id,
        user_alias=user.alias,
        tool_name=claimed.tool_name,
        stage="mcp_call",
        decision="allow",
        reason_code="DRAFT_CREATED",
        policy_version=decision.policy_version,
        duration_ms=int((time.monotonic() - start) * 1000),
    )

    return {
        "request_id": request_id,
        "proposal_id": proposal_id,
        "tool_name": claimed.tool_name,
        "status": "completed",
        "result": raw_result,
    }
