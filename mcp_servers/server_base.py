"""Shared setup for every MCP server: host, port, health check, DNS-rebinding guard, and
metrics (every tool call is counted and timed; sent to Application Insights when
APPLICATIONINSIGHTS_CONNECTION_STRING is set).

Environment:
  MCP_HOST           bind address (default 127.0.0.1; containers use 0.0.0.0)
  MCP_PORT           port (each server has its own default)
  MCP_ALLOWED_HOSTS  comma-separated Host headers to accept, e.g. "repo-mcp:8000,localhost:8101".
                     Unset: localhost only. Set to "*" to turn the guard off (not recommended).
"""

from __future__ import annotations

import functools
import inspect
import os
import time

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse

from common import telemetry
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


def _timed(server: str, fn):
    """Wrap a tool function so each call records its duration and outcome. functools.wraps
    keeps the signature, which FastMCP reads to build the tool's input schema."""
    tool = fn.__name__

    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def async_wrapper(*args, **kwargs):
            started, ok = time.monotonic(), False
            try:
                result = await fn(*args, **kwargs)
                ok = True
                return result
            finally:
                telemetry.record_mcp_call(server, tool, time.monotonic() - started, ok)

        return async_wrapper

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        started, ok = time.monotonic(), False
        try:
            result = fn(*args, **kwargs)
            ok = True
            return result
        finally:
            telemetry.record_mcp_call(server, tool, time.monotonic() - started, ok)

    return wrapper


def _instrument_tools(server: FastMCP, name: str) -> None:
    register = server.tool

    def tool(*args, **kwargs):
        decorator = register(*args, **kwargs)

        def apply(fn):
            decorator(_timed(name, fn))
            return fn  # the module keeps the plain function (tests call it directly)

        return apply

    server.tool = tool


def build_server(name: str, instructions: str, default_port: int) -> FastMCP:
    configure_logging(os.environ.get("LOG_LEVEL", "INFO"))
    telemetry.configure_telemetry(name)
    port = int(os.environ.get("MCP_PORT", default_port))
    server = FastMCP(
        name,
        instructions=instructions,
        host=os.environ.get("MCP_HOST", "127.0.0.1"),
        port=port,
        streamable_http_path="/mcp",
        transport_security=_transport_security(port),
    )

    _instrument_tools(server, name)

    @server.custom_route("/health", methods=["GET"], include_in_schema=False)
    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "server": name})

    return server
