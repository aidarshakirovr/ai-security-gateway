"""Entrypoint for running the isolated local MCP ticket server container."""

from __future__ import annotations

import logging
import os
from pathlib import Path

import uvicorn

from ai_security_gateway.mcp_server.server import create_mcp_tickets_app


def main() -> None:
    for noisy in ("uvicorn.access", "mcp"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    data_file_env = os.environ.get("MCP_TICKETS_DATA_FILE", "/tmp/aisg_mcp_tickets.json")  # noqa: S108
    host = os.environ.get("MCP_HOST", "0.0.0.0")  # noqa: S104
    port = int(os.environ.get("MCP_PORT", "8100"))
    service_token = os.environ.get("MCP_SERVICE_TOKEN", "")
    if not service_token:
        raise RuntimeError("MCP_SERVICE_TOKEN must be set for aisg-tickets-mcp")

    app, _, _ = create_mcp_tickets_app(
        service_token=service_token,
        data_file=Path(data_file_env),
    )
    uvicorn.run(app, host=host, port=port, access_log=False)


if __name__ == "__main__":
    main()
