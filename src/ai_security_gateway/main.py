"""FastAPI application entrypoint for AI Security Gateway."""

from __future__ import annotations

import uuid

from fastapi import FastAPI
from pydantic import BaseModel

from ai_security_gateway.adapters.base import AdapterRequest, ChatMessagePayload, ModelAdapter
from ai_security_gateway.adapters.simulator import SimulatorAdapter


class SimpleMessage(BaseModel):
    role: str
    content: str


class SimpleChatRequest(BaseModel):
    model: str
    messages: list[SimpleMessage]
    stream: bool = False


def create_app(adapter: ModelAdapter | None = None) -> FastAPI:
    app = FastAPI(title="AI Security Gateway", version="0.1.0")
    app.state.adapter = adapter or SimulatorAdapter()

    @app.get("/health/live")
    async def health_live() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/chat/completions")
    async def chat_completions(payload: SimpleChatRequest) -> dict[str, object]:
        request_id = str(uuid.uuid4())
        adapter_req = AdapterRequest(
            request_id=request_id,
            model_alias=payload.model,
            messages=tuple(
                ChatMessagePayload(role=m.role, content=m.content) for m in payload.messages
            ),
        )
        resp = await app.state.adapter.generate(adapter_req)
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

    return app
