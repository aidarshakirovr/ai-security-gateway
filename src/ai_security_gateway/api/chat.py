"""POST /v1/chat/completions with strict contract, size limits, atomic quotas, and timeouts."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from ai_security_gateway.adapters.base import (
    AdapterRequest,
    ChatMessagePayload,
    ModelAdapterTimeoutError,
    ModelAdapterUnavailableError,
)
from ai_security_gateway.auth.dependencies import require_authenticated_user
from ai_security_gateway.auth.models import AuthenticatedUser
from ai_security_gateway.errors import GatewayError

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

    # 1. Validate dialog-level contract rules across full history
    _validate_dialog_limits(
        payload,
        max_messages=settings.max_messages,
        max_message_chars=settings.max_message_chars,
    )

    # 2. Policy & RBAC check
    decision = policy_engine.evaluate_chat_access(user.roles, payload.model)
    if not decision.allowed:
        await audit.record(
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="policy",
            decision="deny",
            reason_code=decision.reason_code,
            policy_version=decision.policy_version,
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
        await audit.record(
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="quota",
            decision="deny",
            reason_code="RATE_LIMIT_EXCEEDED",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=429,
            reason_code="RATE_LIMIT_EXCEEDED",
            message="Исчерпана минутная квота запросов к модели. Повторите попытку позже.",
            headers={"Retry-After": str(quota_result.retry_after_seconds)},
        )

    # 4. Build adapter request with server-controlled system prompt
    adapter_messages = (
        ChatMessagePayload(role="system", content=settings.system_prompt),
        *(ChatMessagePayload(role=m.role, content=m.content) for m in payload.messages),
    )
    adapter_req = AdapterRequest(
        request_id=request_id,
        model_alias=payload.model,
        messages=adapter_messages,
        max_tokens=decision.max_response_tokens,
    )

    # 5. Call model adapter with concurrency limit and strict timeout (no automatic retries)
    semaphore: asyncio.Semaphore = request.app.state.model_semaphore
    try:
        async with semaphore:
            resp = await asyncio.wait_for(
                request.app.state.adapter.generate(adapter_req),
                timeout=settings.model_timeout_seconds,
            )
    except (TimeoutError, ModelAdapterTimeoutError) as exc:
        await audit.record(
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="model",
            decision="error",
            reason_code="MODEL_TIMEOUT",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=504,
            reason_code="MODEL_TIMEOUT",
            message="Превышено время ожидания ответа от локальной модели.",
        ) from exc
    except ModelAdapterUnavailableError as exc:
        await audit.record(
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="model",
            decision="error",
            reason_code="MODEL_UNAVAILABLE",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=502,
            reason_code="MODEL_UNAVAILABLE",
            message="Локальная модель временно недоступна.",
        ) from exc

    # 6. Enforce maximum response length
    content = resp.content
    if len(content) > settings.max_response_chars:
        await audit.record(
            request_id=request_id,
            user_alias=user.alias,
            model_alias=payload.model,
            stage="output",
            decision="deny",
            reason_code="RESPONSE_TOO_LARGE",
            policy_version=decision.policy_version,
            duration_ms=int((time.monotonic() - start) * 1000),
        )
        raise GatewayError(
            status_code=502,
            reason_code="RESPONSE_TOO_LARGE",
            message="Ответ модели превысил допустимый размер.",
        )

    await audit.record(
        request_id=request_id,
        user_alias=user.alias,
        model_alias=payload.model,
        stage="model",
        decision="allow",
        reason_code="ALLOWED",
        policy_version=decision.policy_version,
        duration_ms=int((time.monotonic() - start) * 1000),
    )

    return {
        "id": request_id,
        "object": "chat.completion",
        "model": resp.model_alias,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": resp.finish_reason,
            }
        ],
    }
