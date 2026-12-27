"""POST /v1/chat/completions endpoint with Auth + RBAC + Policy enforcement."""

from __future__ import annotations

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


class ChatMessageInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["user", "assistant"]
    content: str = Field(min_length=1)


class ChatCompletionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model: str = Field(min_length=1, max_length=64)
    messages: list[ChatMessageInput] = Field(min_length=1)
    stream: Literal[False] = False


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

    try:
        resp = await request.app.state.adapter.generate(adapter_req)
    except ModelAdapterTimeoutError as exc:
        raise GatewayError(
            status_code=504,
            reason_code="MODEL_TIMEOUT",
            message="Превышено время ожидания ответа от локальной модели.",
        ) from exc
    except ModelAdapterUnavailableError as exc:
        raise GatewayError(
            status_code=502,
            reason_code="MODEL_UNAVAILABLE",
            message="Локальная модель временно недоступна.",
        ) from exc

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
                "message": {"role": "assistant", "content": resp.content},
                "finish_reason": resp.finish_reason,
            }
        ],
    }
