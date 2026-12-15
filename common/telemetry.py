"""OpenTelemetry metrics for CodeGuardian AI (Phase 13).

With APPLICATIONINSIGHTS_CONNECTION_STRING set, ``configure_telemetry`` sends traces,
metrics and logs to Application Insights (Azure Monitor OpenTelemetry distro); without
it the OpenTelemetry API is a no-op, so local runs and tests are unaffected.

Metrics (all prefixed ``codeguardian.``):

    scan.duration        histogram, seconds   mode, status, decision
    scans                counter              mode, status, decision
    findings             counter              severity, category
    validator.rejected   counter              (candidates the Code Validation Agent rejected)
    llm.tokens           counter              agent, skill, kind (input/output)
    llm.cost_usd         counter              agent, skill (estimate from configured prices)
    tool.calls           counter              agent, skill

Each scan also carries its scan id on traces and logs, so a workbook can join them.
"""

from __future__ import annotations

import os
from functools import lru_cache

from opentelemetry import metrics

SERVICE_ENV = "APPLICATIONINSIGHTS_CONNECTION_STRING"
# Default token prices (USD per million) for gpt-4.1-mini; override with
# LLM_PRICE_INPUT_PER_M / LLM_PRICE_OUTPUT_PER_M if your deployment differs.
DEFAULT_PRICE_INPUT = 0.40
DEFAULT_PRICE_OUTPUT = 1.60

_configured: dict[str, bool] = {}


def configure_telemetry(service_name: str) -> bool:
    """Send telemetry to Application Insights if a connection string is configured."""
    if service_name in _configured:
        return _configured[service_name]
    connection = os.environ.get(SERVICE_ENV)
    enabled = False
    if connection:
        from azure.monitor.opentelemetry import configure_azure_monitor

        os.environ.setdefault("OTEL_SERVICE_NAME", service_name)
        configure_azure_monitor(connection_string=connection)
        enabled = True
    _configured[service_name] = enabled
    return enabled


@lru_cache(maxsize=1)
def _instruments() -> dict:
    meter = metrics.get_meter("codeguardian")
    return {
        "duration": meter.create_histogram(
            "codeguardian.scan.duration", unit="s", description="Scan duration"
        ),
        "scans": meter.create_counter("codeguardian.scans", description="Scans finished"),
        "findings": meter.create_counter(
            "codeguardian.findings", description="Validated findings reported"
        ),
        "rejected": meter.create_counter(
            "codeguardian.validator.rejected", description="Candidates rejected by validation"
        ),
        "tokens": meter.create_counter(
            "codeguardian.llm.tokens", unit="{token}", description="LLM tokens"
        ),
        "cost": meter.create_counter(
            "codeguardian.llm.cost_usd", unit="USD", description="Estimated LLM cost"
        ),
        "tools": meter.create_counter("codeguardian.tool.calls", description="Tool calls"),
        "mcp_calls": meter.create_counter(
            "codeguardian.mcp.calls", description="MCP tool calls served"
        ),
        "mcp_duration": meter.create_histogram(
            "codeguardian.mcp.duration", unit="s", description="MCP tool call duration"
        ),
    }


def token_cost(input_tokens: int, output_tokens: int) -> float:
    price_in = float(os.environ.get("LLM_PRICE_INPUT_PER_M", DEFAULT_PRICE_INPUT))
    price_out = float(os.environ.get("LLM_PRICE_OUTPUT_PER_M", DEFAULT_PRICE_OUTPUT))
    return (input_tokens * price_in + output_tokens * price_out) / 1_000_000


def record_agent_usage(agent: str, skill: str, usage: dict | None) -> None:
    """Tokens, estimated cost and tool calls of one agent task."""
    if not usage:
        return
    m = _instruments()
    attrs = {"agent": agent, "skill": skill}
    tin, tout = int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0))
    m["tokens"].add(tin, {**attrs, "kind": "input"})
    m["tokens"].add(tout, {**attrs, "kind": "output"})
    m["cost"].add(token_cost(tin, tout), attrs)
    m["tools"].add(int(usage.get("tool_calls", 0)), attrs)


def record_scan(
    *,
    mode: str,
    status: str,
    decision: str | None,
    seconds: float,
    findings: list[dict],
    rejected: int,
) -> None:
    """One finished scan: duration, outcome, findings by severity, validator rejections."""
    m = _instruments()
    attrs = {"mode": mode or "full", "status": status, "decision": decision or "none"}
    m["duration"].record(seconds, attrs)
    m["scans"].add(1, attrs)
    for f in findings:
        m["findings"].add(
            1, {"severity": f.get("severity", "?"), "category": f.get("category", "?")}
        )
    if rejected:
        m["rejected"].add(rejected)


def record_mcp_call(server: str, tool: str, seconds: float, ok: bool) -> None:
    """One tool call served by an MCP server (repo-, analysis- or github-mcp)."""
    m = _instruments()
    attrs = {"server": server, "tool": tool, "status": "ok" if ok else "error"}
    m["mcp_calls"].add(1, attrs)
    m["mcp_duration"].record(seconds, attrs)
