"""POST /v1/chat/completions with contract validation, quotas, secret blocking, and PII masking."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from ai_security_gateway.adapters.base import (
    ModelAdapterError,
    ModelAdapterFormatError,
    ModelAdapterTimeoutError,
    ModelAdapterUnavailableError,
)
from ai_security_gateway.audit.logger import AuditStore, AuditWriteError
from ai_security_gateway.auth.dependencies import require_authenticated_user
from ai_security_gateway.auth.models import AuthenticatedUser
from ai_security_gateway.errors import GatewayError
from ai_security_gateway.security.output_guard import validate_and_sanitize_output
from ai_security_gateway.security.sanitizer import sanitize_chat_request

router = APIRouter(tags=["chat"])

_URL_PATTERN = re.compile(
    r"(?:https?|ftp|file)://\S+|(?:data|javascript):[^\s]+|\bwww\.[a-zA-Z0-9-]+\.[a-zA-Z]{2,}",
    re.IGNORECASE,
)


class ChatMessageInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["user", "assistant"]
    content: str = Field(min_length=1)


class ChatCompletionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model: str = Field(min_length=1, max_length=64)
    messages: list[ChatMessageInput] = Field(min_length=1)
    stream: Literal[False] = False


async def _record_mandatory_audit(
    audit: AuditStore,
    *,
    request_id: str,
    user_alias: str,
    model_alias: str,
    stage: str,
    decision: str,
    reason_code: str,
    policy_version: str,
    duration_ms: int,
    secret_matches_count: int = 0,
    pii_masked_count: int = 0,
) -> None:
    try:
        await audit.record(
            request_id=request_id,
            user_alias=user_alias,
            model_alias=model_alias,
            stage=stage,
            decision=decision,
            reason_code=reason_code,
            policy_version=policy_version,
            duration_ms=duration_ms,
            secret_matches_count=secret_matches_count,
            pii_masked_count=pii_masked_count,
        )
    except AuditWriteError as exc:
        raise GatewayError(
            status_code=503,
            reason_code="AUDIT_UNAVAILABLE",
            message=(
                "Обязательный журнал аудита недоступен. "
                "Обработка и выдача результата остановлены."
            ),
        ) from exc


def _validate_dialog_limits(
    payload: ChatCompletionRequest,
    *,
    max_messages: int,
    max_message_chars: int,
) -> None:
    if len(payload.messages) > max_messages:
        raise GatewayError(
            status_code=422,
            reason_code="TOO_MANY_MESSAGES",
            message=f"Превышено допустимое число сообщений в диалоге (максимум {max_messages}).",
        )

    for msg in payload.messages:
        if len(msg.content) > max_message_chars:
            raise GatewayError(
                status_code=422,
                reason_code="MESSAGE_TOO_LONG",
                message=(
                    f"Превышена допустимая длина сообщения (максимум {max_message_chars} символов)."
                ),
            )
        if _URL_PATTERN.search(msg.content):
            raise GatewayError(
                status_code=422,
                reason_code="URL_NOT_ALLOWED",
                message="Произвольные URL в сообщениях диалога запрещены контрактом API.",
            )


@router.post("/v1/chat/completions")
async def chat_completions(
    payload: ChatCompletionRequest,
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(require_authenticated_user)],
) -> dict[str, object]:
    start = time.monotonic()
    request_id: str = request.state.request_id
    policy_engine = request.app.state.policy_engine
    audit = request.app.state.audit_recorder
    settings = request.app.state.settings
    inspector = request.app.state.security_inspector

    # 1. Validate dialog-level contract rules across full history
    _validate_dialog_limits(
        payload,
        max_messages=settings.max_messages,
        max_message_chars=settings.max_message_chars,
    )

    # 2. Policy & RBAC check
    decision = policy_engine.evaluate_chat_access(user.roles, payload.model)
    version_tag = f"{decision.policy_version}/{inspector.rules_version}"
    if not decision.allowed:
        await _record_mandatory_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="policy",
            decision="deny",
            reason_code=decision.reason_code,
            policy_version=version_tag,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=403,
            reason_code=decision.reason_code,
            message="Доступ к выбранной модели запрещён политикой безопасности.",
        )

    # 3. Atomic per-user, per-model minute quota check
    quota_limit = (
        decision.rate_limit_per_minute
        if decision.rate_limit_per_minute > 0
        else settings.rate_limit_requests_per_minute
    )
    quota_result = await request.app.state.quota_store.acquire(
        user_subject=user.subject,
        model_alias=payload.model,
        limit=quota_limit,
    )
    if not quota_result.allowed:
        await _record_mandatory_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="quota",
            decision="deny",
            reason_code="RATE_LIMIT_EXCEEDED",
            policy_version=version_tag,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=429,
            reason_code="RATE_LIMIT_EXCEEDED",
            message="Исчерпана минутная квота запросов к модели. Повторите попытку позже.",
            headers={"Retry-After": str(quota_result.retry_after_seconds)},
        )

    # 4. Security inspection: block secrets first, mask PII, construct & re-verify clean request
    sec_cfg = policy_engine.document.security
    try:
        sanitized = sanitize_chat_request(
            request_id=request_id,
            model_alias=payload.model,
            system_prompt=settings.system_prompt,
            messages=[(m.role, m.content) for m in payload.messages],
            max_tokens=decision.max_response_tokens,
            block_secrets=sec_cfg.block_secrets,
            do_mask_pii=sec_cfg.mask_pii,
            allowed_pii_categories=frozenset(sec_cfg.allowed_pii_categories),
            secret_inspector=inspector,
        )
    except GatewayError as exc:
        await _record_mandatory_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="input_security",
            decision="error" if exc.status_code >= 500 else "deny",
            reason_code=exc.reason_code,
            policy_version=version_tag,
            duration_ms=int((time.monotonic() - start) * 1000),
            secret_matches_count=exc.secret_matches_count,
        )
        raise

    input_pii_count = sum(sanitized.masked_counts.values())
    if input_pii_count > 0:
        await _record_mandatory_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="input_security",
            decision="allow",
            reason_code="PII_MASKED_INPUT",
            policy_version=version_tag,
            duration_ms=int((time.monotonic() - start) * 1000),
            pii_masked_count=input_pii_count,
        )

    # 5. Record start of allowed operation BEFORE invoking the model (mandatory audit)
    await _record_mandatory_audit(
        audit,
        request_id=request_id,
        user_alias=user.alias,
        model_alias=payload.model,
        stage="model_call",
        decision="started",
        reason_code="MODEL_CALL_STARTED",
        policy_version=version_tag,
        duration_ms=int((time.monotonic() - start) * 1000),
    )

    # 6. Call model adapter strictly with the verified clean request object
    semaphore: asyncio.Semaphore = request.app.state.model_semaphore
    try:
        async with semaphore:
            resp = await asyncio.wait_for(
                request.app.state.adapter.generate(sanitized.clean_request),
                timeout=settings.model_timeout_seconds,
            )
    except (TimeoutError, ModelAdapterTimeoutError) as exc:
        await _record_mandatory_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="model",
            decision="error",
            reason_code="MODEL_TIMEOUT",
            policy_version=version_tag,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=504,
            reason_code="MODEL_TIMEOUT",
            message="Превышено время ожидания ответа от локальной модели.",
        ) from exc
    except ModelAdapterFormatError as exc:
        await _record_mandatory_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="output_security",
            decision="deny",
            reason_code="INVALID_MODEL_RESPONSE",
            policy_version=version_tag,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=502,
            reason_code="INVALID_MODEL_RESPONSE",
            message="Ответ модели не соответствует допустимому формату.",
        ) from exc
    except (ModelAdapterUnavailableError, ModelAdapterError) as exc:
        await _record_mandatory_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="model",
            decision="error",
            reason_code="MODEL_UNAVAILABLE",
            policy_version=version_tag,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=502,
            reason_code="MODEL_UNAVAILABLE",
            message="Локальная модель временно недоступна.",
        ) from exc

    # 6. Untrusted output inspection: format/size, strip provider fields, secrets, PII
    try:
        safe_output = validate_and_sanitize_output(
            resp,
            expected_model_alias=payload.model,
            max_response_chars=settings.max_response_chars,
            block_secrets=sec_cfg.block_secrets,
            do_mask_pii=sec_cfg.mask_pii,
            allowed_pii_categories=frozenset(sec_cfg.allowed_pii_categories),
            secret_inspector=inspector,
        )
    except GatewayError as exc:
        await _record_mandatory_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="output_security",
            decision="error" if exc.status_code >= 500 else "deny",
            reason_code=exc.reason_code,
            policy_version=version_tag,
            duration_ms=int((time.monotonic() - start) * 1000),
            secret_matches_count=exc.secret_matches_count,
        )
        raise

    output_pii_count = sum(safe_output.masked_counts.values())
    if output_pii_count > 0:
        await _record_mandatory_audit(
            audit,
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="output_security",
            decision="allow",
            reason_code="PII_MASKED_OUTPUT",
            policy_version=version_tag,
            duration_ms=int((time.monotonic() - start) * 1000),
            pii_masked_count=output_pii_count,
        )

    reason = (
        "MASKED" if (sanitized.masked_counts or safe_output.masked_counts) else "ALLOWED"
    )
    await _record_mandatory_audit(
        audit,
        request_id=request_id,
        user_alias=user.alias,
        model_alias=payload.model,
        stage="model_call",
        decision="allow",
        reason_code=reason,
        policy_version=version_tag,
        duration_ms=int((time.monotonic() - start) * 1000),
    )

    return {
        "id": request_id,
        "object": "chat.completion",
        "model": payload.model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": safe_output.content},
                "finish_reason": safe_output.finish_reason,
            }
        ],
    }
