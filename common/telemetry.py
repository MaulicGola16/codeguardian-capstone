"""Telemetry for CodeGuardian AI: metrics, traces and the shared helpers (v1.1 section 7).

    setup_telemetry("scanner-agent")      # once, at service start-up

Destinations, chosen by environment:

    METRICS_PORT=9464                     Prometheus scrapes http://<service>:9464/metrics
    OTEL_EXPORTER_OTLP_ENDPOINT=http://tempo:4318   traces (OTLP/HTTP) to Grafana Tempo
    APPLICATIONINSIGHTS_CONNECTION_STRING          Azure Monitor (used only when neither
                                                   of the two above is set)

With none of them set the OpenTelemetry API is a no-op, so tests and local runs are
unaffected. Outgoing HTTP calls (A2A, MCP, Azure OpenAI, GitHub) carry the W3C
``traceparent`` header, so one scan is one trace across every service.

Metrics follow the catalogue in section 7.3 (Prometheus names in brackets: dots become
underscores). Dimensions are kept to small fixed sets; scan ids, file paths and user
names never become dimensions (section 7.12).

    cg.scans.total             mode, status (ok, failed, timeout)
    cg.scan.duration_ms        mode
    cg.scan.tokens             mode                 tokens of one scan (budget alert)
    cg.step.duration_ms        agent, step
    cg.findings.total          severity, category
    cg.validator.rejected      reason
    cg.report.validation       result (approved, defects)
    cg.pr.decisions            decision (approve, warn, block, override, fail_closed)
    cg.pr.time_to_decision_ms
    cg.llm.tokens              deployment, kind (prompt, completion), agent
    cg.llm.cost_usd            deployment, agent    estimate from configured prices
    cg.llm.latency_ms          deployment, agent
    cg.llm.errors              code
    cg.tool.calls              tool, status
    cg.tool.duration_ms        tool
    cg.mcp.calls / cg.mcp.duration_ms   server, tool, status   (served by MCP servers)
    cg.retries.total           component, error_code
    cg.rag.latency_ms, cg.rag.empty     index
    cg.webhook.events          event, outcome (accepted, bad_signature, ignored, duplicate)
    cg.feedback.total          type
    cg.errors.total            service, code
    cg.security.events         type (prompt_injection_suspected)
    cg.agent.tasks             agent, skill, status
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from functools import lru_cache

from opentelemetry import metrics, trace

SERVICE_ENV = "APPLICATIONINSIGHTS_CONNECTION_STRING"
# Default token prices (USD per million) for gpt-4.1-mini; override with
# LLM_PRICE_INPUT_PER_M / LLM_PRICE_OUTPUT_PER_M if your deployment differs.
DEFAULT_PRICE_INPUT = 0.40
DEFAULT_PRICE_OUTPUT = 1.60

_configured: dict[str, dict] = {}


def service_name() -> str:
    return os.environ.get("OTEL_SERVICE_NAME", "codeguardian")


def setup_telemetry(name: str) -> dict:
    """Configure metrics and traces for one service; returns what was enabled."""
    if name in _configured:
        return _configured[name]
    os.environ.setdefault("OTEL_SERVICE_NAME", name)
    port = os.environ.get("METRICS_PORT", "").strip()
    otlp = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    enabled = {"prometheus": False, "tracing": False, "azure_monitor": False}

    if not port and not otlp and os.environ.get(SERVICE_ENV):
        from azure.monitor.opentelemetry import configure_azure_monitor

        configure_azure_monitor(connection_string=os.environ[SERVICE_ENV])
        enabled["azure_monitor"] = True
        _configured[name] = enabled
        return enabled

    from opentelemetry.sdk.resources import Resource

    resource = Resource.create(
        {
            "service.name": name,
            "service.namespace": "codeguardian",
            "deployment.environment": os.environ.get("CG_ENVIRONMENT", "local"),
        }
    )
    if port:
        from opentelemetry.exporter.prometheus import PrometheusMetricReader
        from opentelemetry.sdk.metrics import MeterProvider
        from prometheus_client import start_http_server

        start_http_server(int(port), addr=os.environ.get("METRICS_HOST", "0.0.0.0"))  # noqa: S104  # nosec B104 - container-internal port
        metrics.set_meter_provider(
            MeterProvider(
                resource=resource,
                metric_readers=[PrometheusMetricReader()],
                views=histogram_views(),
            )
        )
        enabled["prometheus"] = True
        prime_counters(name)
    if otlp:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
        from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased

        ratio = float(os.environ.get("OTEL_TRACES_SAMPLE_RATIO", "1.0"))  # 100% in the project
        provider = TracerProvider(resource=resource, sampler=ParentBased(TraceIdRatioBased(ratio)))
        provider.add_span_processor(
            BatchSpanProcessor(OTLPSpanExporter(endpoint=otlp.rstrip("/") + "/v1/traces"))
        )
        trace.set_tracer_provider(provider)
        enabled["tracing"] = True
    if enabled["tracing"]:
        # Inject traceparent into every outgoing httpx call: A2A, MCP, OpenAI, GitHub.
        from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

        HTTPXClientInstrumentor().instrument()
    _configured[name] = enabled
    return enabled


# Histogram buckets sized for what is measured (the SDK default stops at 10 s).
BUCKETS = {
    "cg.scan.duration_ms": [
        5e3,
        15e3,
        30e3,
        60e3,
        90e3,
        120e3,
        180e3,
        240e3,
        300e3,
        450e3,
        600e3,
        900e3,
    ],
    "cg.pr.time_to_decision_ms": [15e3, 30e3, 60e3, 90e3, 120e3, 180e3, 300e3, 600e3, 900e3],
    "cg.step.duration_ms": [100, 500, 1e3, 2.5e3, 5e3, 10e3, 20e3, 30e3, 45e3, 60e3, 120e3, 300e3],
    "cg.llm.latency_ms": [250, 500, 1e3, 2e3, 3e3, 5e3, 8e3, 12e3, 20e3, 30e3, 60e3, 120e3],
    "cg.tool.duration_ms": [10, 50, 100, 250, 500, 1e3, 2.5e3, 5e3, 10e3, 30e3, 60e3],
    "cg.mcp.duration_ms": [10, 50, 100, 250, 500, 1e3, 2.5e3, 5e3, 10e3, 30e3, 60e3],
    "cg.rag.latency_ms": [50, 100, 250, 500, 1e3, 2e3, 5e3, 10e3],
    "cg.scan.tokens": [1e3, 5e3, 10e3, 25e3, 50e3, 100e3, 150e3, 200e3, 300e3, 400e3, 600e3],
}


def histogram_views() -> list:
    from opentelemetry.sdk.metrics.view import ExplicitBucketHistogramAggregation, View

    return [
        View(instrument_name=name, aggregation=ExplicitBucketHistogramAggregation(bounds))
        for name, bounds in BUCKETS.items()
    ]


def configure_telemetry(name: str) -> bool:
    """Backward-compatible name for setup_telemetry; True if anything was enabled."""
    return any(setup_telemetry(name).values())


def instrument_asgi(app):
    """Server-side tracing (extracts the caller's traceparent) for a FastAPI/Starlette app."""
    if not _configured.get(service_name(), {}).get("tracing"):
        return app
    from opentelemetry.instrumentation.asgi import OpenTelemetryMiddleware

    # no spans for health checks, nor for each ASGI send/receive message (noise)
    return OpenTelemetryMiddleware(
        app, excluded_urls="health,ready,metrics", exclude_spans=["receive", "send"]
    )


def tracer():
    return trace.get_tracer("codeguardian")


SAFE_ATTR_TYPES = (str, bool, int, float)


@contextmanager
def span(name: str, **attributes):
    """A span with business attributes (scan_id, repository, step...). Values are
    truncated; never pass source code, prompts or secrets (section 7.12)."""
    with tracer().start_as_current_span(name) as s:
        for key, value in attributes.items():
            if value is None:
                continue
            if not isinstance(value, SAFE_ATTR_TYPES):
                value = str(value)
            if isinstance(value, str):
                value = value[:200]
            s.set_attribute(f"cg.{key}" if not key.startswith(("cg.", "http.")) else key, value)
        yield s


def current_trace_id() -> str | None:
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx.is_valid else None


# Span name of each agent skill (section 7.5).
SKILL_SPANS = {
    "plan_scan": "agent.plan",
    "scan_files": "agent.scan",
    "scan_diff": "agent.scan",
    "validate_findings": "agent.validate",
    "build_report": "agent.report",
    "validate_report": "agent.validate_report",
    "decide_pr": "gate.decide",
    "publish_result": "gate.publish",
}


@lru_cache(maxsize=1)
def _instruments() -> dict:
    m = metrics.get_meter("codeguardian")
    c, h = m.create_counter, m.create_histogram
    return {
        "scans": c("cg.scans.total", description="Scans finished"),
        "scan_ms": h("cg.scan.duration_ms", description="End-to-end scan duration (ms)"),
        "scan_tokens": h("cg.scan.tokens", description="LLM tokens of one scan"),
        "step_ms": h("cg.step.duration_ms", description="Duration of one agent step (ms)"),
        "findings": c("cg.findings.total", description="Validated findings reported"),
        "rejected": c("cg.validator.rejected", description="Candidates rejected by validation"),
        "report": c("cg.report.validation", description="Report validation outcomes"),
        "decisions": c("cg.pr.decisions", description="PR gate decisions"),
        "decision_ms": h("cg.pr.time_to_decision_ms", description="PR event to decision (ms)"),
        "tokens": c("cg.llm.tokens", description="LLM tokens"),
        "cost": c("cg.llm.cost_usd", description="Estimated LLM cost (USD)"),
        "llm_ms": h("cg.llm.latency_ms", description="Model response time (ms)"),
        "llm_errors": c("cg.llm.errors", description="Failed model calls"),
        "tools": c("cg.tool.calls", description="Tool calls made by agents"),
        "tool_ms": h("cg.tool.duration_ms", description="Tool call duration (ms)"),
        "mcp_calls": c("cg.mcp.calls", description="Tool calls served by MCP servers"),
        "mcp_ms": h("cg.mcp.duration_ms", description="MCP tool duration (ms)"),
        "retries": c("cg.retries.total", description="Retries of transient failures"),
        "rag_ms": h("cg.rag.latency_ms", description="Knowledge retrieval latency (ms)"),
        "rag_empty": c("cg.rag.empty", description="Retrievals with no passages"),
        "webhooks": c("cg.webhook.events", description="GitHub webhook deliveries"),
        "feedback": c("cg.feedback.total", description="Developer feedback decisions"),
        "errors": c("cg.errors.total", description="Errors by taxonomy code"),
        "tasks": c("cg.agent.tasks", description="Agent tasks served"),
        "changes": c("cg.findings.changes", description="Findings new/existing/fixed per scan"),
        "security": c("cg.security.events", description="Security events (e.g. prompt injection)"),
    }


def token_cost(input_tokens: int, output_tokens: int) -> float:
    price_in = float(os.environ.get("LLM_PRICE_INPUT_PER_M", DEFAULT_PRICE_INPUT))
    price_out = float(os.environ.get("LLM_PRICE_OUTPUT_PER_M", DEFAULT_PRICE_OUTPUT))
    return (input_tokens * price_in + output_tokens * price_out) / 1_000_000


def record_agent_usage(agent: str, skill: str, usage: dict | None, ok: bool = True) -> None:
    """One agent task served (tokens are counted per model call, see record_llm)."""
    _instruments()["tasks"].add(
        1, {"agent": agent, "skill": skill, "status": "ok" if ok else "error"}
    )


def record_step(agent: str, step: str, ms: float) -> None:
    _instruments()["step_ms"].record(ms, {"agent": agent, "step": step})


def record_scan(
    *,
    mode: str,
    status: str,
    decision: str | None,
    seconds: float,
    findings: list[dict],
    rejected: int,
    tokens: int = 0,
) -> None:
    """One finished scan. status: ok, failed or timeout."""
    m = _instruments()
    mode = mode or "full"
    m["scans"].add(1, {"mode": mode, "status": status})
    m["scan_ms"].record(seconds * 1000, {"mode": mode})
    if tokens:
        m["scan_tokens"].record(tokens, {"mode": mode})
    for f in findings:
        m["findings"].add(
            1, {"severity": f.get("severity", "?"), "category": f.get("category", "?")}
        )
    if rejected:
        m["rejected"].add(rejected, {"reason": "not_confirmed"})


def record_changes(new: int, existing: int, fixed: int) -> None:
    m = _instruments()["changes"]
    for change, n in (("new", new), ("existing", existing), ("fixed", fixed)):
        if n:
            m.add(n, {"change": change})


def record_rejections(reasons: dict[str, int]) -> None:
    for reason, n in reasons.items():
        if n:
            _instruments()["rejected"].add(n, {"reason": reason})


def record_report_validation(approved: bool) -> None:
    _instruments()["report"].add(1, {"result": "approved" if approved else "defects"})


def record_pr_decision(decision: str, ms_to_decision: float | None = None) -> None:
    """decision: approve, warn, block, override or fail_closed."""
    m = _instruments()
    m["decisions"].add(1, {"decision": decision})
    if ms_to_decision is not None:
        m["decision_ms"].record(ms_to_decision)


def record_llm(
    *, deployment: str, agent: str, ms: float, tokens_in: int, tokens_out: int, error: str | None
) -> None:
    m = _instruments()
    attrs = {"deployment": deployment, "agent": agent}
    m["llm_ms"].record(ms, attrs)
    if tokens_in:
        m["tokens"].add(tokens_in, {**attrs, "kind": "prompt"})
    if tokens_out:
        m["tokens"].add(tokens_out, {**attrs, "kind": "completion"})
    if tokens_in or tokens_out:
        m["cost"].add(token_cost(tokens_in, tokens_out), attrs)
    if error:
        m["llm_errors"].add(1, {"code": error})


def record_tool(tool: str, ms: float, ok: bool) -> None:
    m = _instruments()
    m["tools"].add(1, {"tool": tool, "status": "ok" if ok else "error"})
    m["tool_ms"].record(ms, {"tool": tool})


def record_mcp_call(server: str, tool: str, seconds: float, ok: bool) -> None:
    """One tool call served by an MCP server (repo-, analysis- or github-mcp)."""
    m = _instruments()
    attrs = {"server": server, "tool": tool, "status": "ok" if ok else "error"}
    m["mcp_calls"].add(1, attrs)
    m["mcp_ms"].record(seconds * 1000, attrs)


def record_retry(component: str, error_code: str) -> None:
    _instruments()["retries"].add(1, {"component": component, "error_code": error_code})


def record_rag(index: str, ms: float, hits: int) -> None:
    m = _instruments()
    m["rag_ms"].record(ms, {"index": index})
    if hits == 0:
        m["rag_empty"].add(1, {"index": index})


KNOWN_EVENTS = {"pull_request", "ping"}


def record_webhook(event: str, outcome: str) -> None:
    # The event name comes from a request header an attacker controls on forged requests:
    # only known names become label values (no unbounded series, section 7.12).
    event = event if event in KNOWN_EVENTS else "other"
    _instruments()["webhooks"].add(1, {"event": event, "outcome": outcome})


def prime_counters(service: str) -> None:
    """Create the alert-relevant counters at 0 when a service starts. Prometheus'
    increase() needs an earlier sample: a counter that first appears at 10 shows no
    increase, so an alert on its first burst would never fire."""
    from common.errors import ErrorCode

    m = _instruments()
    for mode in ("full", "pr"):
        for status in ("ok", "failed", "timeout"):
            m["scans"].add(0, {"mode": mode, "status": status})
    for decision in ("approve", "warn", "block", "override", "fail_closed"):
        m["decisions"].add(0, {"decision": decision})
    for event in ("pull_request", "other"):
        for outcome in ("accepted", "bad_signature", "ignored", "duplicate"):
            m["webhooks"].add(0, {"event": event, "outcome": outcome})
    for code in ("429", "timeout", "content_filter", "config_error", "llm_error"):
        m["llm_errors"].add(0, {"code": code})
    for code in ErrorCode:
        m["errors"].add(0, {"service": service, "code": str(code)})
    for result in ("approved", "defects"):
        m["report"].add(0, {"result": result})
    for kind in ("false_positive", "accepted_risk", "fixed"):
        m["feedback"].add(0, {"type": kind})
    for kind in SECURITY_EVENTS:
        m["security"].add(0, {"type": kind})


def record_feedback(kind: str) -> None:
    _instruments()["feedback"].add(1, {"type": kind})


SECURITY_EVENTS = ("prompt_injection_suspected",)


def record_security_event(kind: str) -> None:
    _instruments()["security"].add(1, {"type": kind if kind in SECURITY_EVENTS else "other"})


def record_error(code: str, service: str | None = None) -> None:
    _instruments()["errors"].add(1, {"service": service or service_name(), "code": str(code)})


__all__ = [
    "configure_telemetry",
    "current_trace_id",
    "instrument_asgi",
    "record_agent_usage",
    "record_error",
    "record_feedback",
    "record_llm",
    "record_mcp_call",
    "record_pr_decision",
    "record_rag",
    "record_rejections",
    "record_report_validation",
    "record_retry",
    "record_security_event",
    "record_scan",
    "record_step",
    "record_tool",
    "record_webhook",
    "service_name",
    "setup_telemetry",
    "span",
    "token_cost",
    "tracer",
]
