"""Shared setup for every MCP server: host, port, health check, DNS-rebinding guard.

Environment:
  MCP_HOST           bind address (default 127.0.0.1; containers use 0.0.0.0)
  MCP_PORT           port (each server has its own default)
  MCP_ALLOWED_HOSTS  comma-separated Host headers to accept, e.g. "repo-mcp:8000,localhost:8101".
                     Unset: localhost only. Set to "*" to turn the guard off (not recommended).
"""

from __future__ import annotations

import os

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse

from common.logging import configure_logging


def _transport_security(port: int) -> TransportSecuritySettings:
    raw = os.environ.get("MCP_ALLOWED_HOSTS", "").strip()
    if raw == "*":
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)
    hosts = [h.strip() for h in raw.split(",") if h.strip()] or [
        f"localhost:{port}",
        f"127.0.0.1:{port}",
    ]
    return TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts)


def build_server(name: str, instructions: str, default_port: int) -> FastMCP:
    configure_logging(os.environ.get("LOG_LEVEL", "INFO"))
    port = int(os.environ.get("MCP_PORT", default_port))
    server = FastMCP(
        name,
        instructions=instructions,
        host=os.environ.get("MCP_HOST", "127.0.0.1"),
        port=port,
        streamable_http_path="/mcp",
        transport_security=_transport_security(port),
    )

    @server.custom_route("/health", methods=["GET"], include_in_schema=False)
    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "server": name})

    return server
