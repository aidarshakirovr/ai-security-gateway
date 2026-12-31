"""The web panel must receive its stylesheet from the gateway."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from starlette.types import Message

from ai_security_gateway.main import create_app


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/static/style.css", "/ui/login"])
async def test_web_panel_and_stylesheet_are_served(path: str) -> None:
    app = create_app()
    sent: list[Message] = []
    received = False
    disconnected = asyncio.Event()

    async def receive() -> Message:
        nonlocal received
        if not received:
            received = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await disconnected.wait()
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    await app(
        {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.4"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "root_path": "",
            "headers": [(b"host", b"testserver")],
            "client": ("127.0.0.1", 1234),
            "server": ("testserver", 80),
        },
        receive,
        send,
    )
    start = next(m for m in sent if m["type"] == "http.response.start")
    assert start["status"] == 200
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    if path.startswith("/static"):
        assert body == Path("src/ai_security_gateway/web/static/style.css").read_bytes()
