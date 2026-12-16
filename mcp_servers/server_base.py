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
from collections.abc import Callable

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
            with telemetry.span("mcp.tool", tool=tool, mcp_server=server) as sp:
                try:
                    result = await fn(*args, **kwargs)
                    ok = True
                    return result
                finally:
                    sp.set_attribute("cg.status", "ok" if ok else "error")
                    telemetry.record_mcp_call(server, tool, time.monotonic() - started, ok)

        return async_wrapper

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        started, ok = time.monotonic(), False
        with telemetry.span("mcp.tool", tool=tool, mcp_server=server) as sp:
            try:
                result = fn(*args, **kwargs)
                ok = True
                return result
            finally:
                sp.set_attribute("cg.status", "ok" if ok else "error")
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


def _traced_run(server: FastMCP):
    """run(transport="streamable-http") with server-side tracing (continues the agent's
    trace from its traceparent header). Other transports run unchanged."""
    original = server.run

    def run(transport: str = "stdio", **kwargs):
        if transport != "streamable-http":
            return original(transport=transport, **kwargs)
        import uvicorn

        app = telemetry.instrument_asgi(server.streamable_http_app())
        uvicorn.run(app, host=server.settings.host, port=server.settings.port, log_config=None)

    server.run = run


def build_server(
    name: str,
    instructions: str,
    default_port: int,
    ready_check: Callable[[], dict[str, str]] | None = None,
) -> FastMCP:
    """ready_check returns {check: "ok" | reason}; /ready answers 503 unless all are ok."""
    configure_logging(os.environ.get("LOG_LEVEL", "INFO"))
    telemetry.setup_telemetry(name)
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

    @server.custom_route("/ready", methods=["GET"], include_in_schema=False)
    async def ready(_: Request) -> JSONResponse:
        checks = ready_check() if ready_check else {}
        ok = all(v == "ok" for v in checks.values())
        return JSONResponse(
            {"status": "ready" if ok else "not_ready", "server": name, "checks": checks},
            status_code=200 if ok else 503,
        )

    _traced_run(server)

    return server
