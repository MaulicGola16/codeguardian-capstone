"""Phase 13: telemetry metrics are recorded with the expected names and attributes."""

from __future__ import annotations

import pytest
from opentelemetry import metrics
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader

from common import telemetry


@pytest.fixture(scope="module")
def reader():
    reader = InMemoryMetricReader()
    metrics.set_meter_provider(MeterProvider(metric_readers=[reader]))
    telemetry._instruments.cache_clear()
    return reader


def collect(reader) -> dict:
    out: dict = {}
    for rm in reader.get_metrics_data().resource_metrics:
        for sm in rm.scope_metrics:
            for m in sm.metrics:
                out[m.name] = [
                    (dict(p.attributes), getattr(p, "value", None) or getattr(p, "sum", None))
                    for p in m.data.data_points
                ]
    return out


def test_metric_catalogue_names_and_dimensions(reader):
    """Names and dimensions follow the v1.1 catalogue (section 7.3)."""
    telemetry.record_scan(
        mode="pr",
        status="ok",
        decision="block",
        seconds=12.5,
        findings=[{"severity": "critical", "category": "vulnerability"}],
        rejected=2,
        tokens=3000,
    )
    telemetry.record_llm(
        deployment="gpt-4.1-mini",
        agent="scanner-agent",
        ms=900,
        tokens_in=1000,
        tokens_out=200,
        error=None,
    )
    telemetry.record_llm(
        deployment="gpt-4.1-mini",
        agent="scanner-agent",
        ms=50,
        tokens_in=0,
        tokens_out=0,
        error="429",
    )
    telemetry.record_step("scanner-agent", "scan_files", 1200)
    telemetry.record_tool("read_file", 30, True)
    telemetry.record_pr_decision("fail_closed", 5000)
    telemetry.record_report_validation(False)
    telemetry.record_retry("a2a", "A2A_UNREACHABLE")
    telemetry.record_rag("security-knowledge", 120, 0)
    telemetry.record_webhook("pull_request", "bad_signature")
    telemetry.record_feedback("false_positive")
    telemetry.record_error("SCAN_TIMEOUT", "orchestrator")
    data = collect(reader)
    assert data["cg.scans.total"][0] == ({"mode": "pr", "status": "ok"}, 1)
    assert data["cg.findings.total"][0][0] == {"severity": "critical", "category": "vulnerability"}
    assert data["cg.validator.rejected"][0][1] == 2
    tokens = {p[0]["kind"]: p[1] for p in data["cg.llm.tokens"]}
    assert tokens == {"prompt": 1000, "completion": 200}
    assert data["cg.llm.errors"][0] == ({"code": "429"}, 1)
    cost = data["cg.llm.cost_usd"][0][1]
    assert cost == pytest.approx((1000 * 0.40 + 200 * 1.60) / 1_000_000)
    assert data["cg.step.duration_ms"][0][0] == {"agent": "scanner-agent", "step": "scan_files"}
    assert data["cg.tool.calls"][0][0] == {"tool": "read_file", "status": "ok"}
    assert data["cg.pr.decisions"][0][0] == {"decision": "fail_closed"}
    assert data["cg.report.validation"][0][0] == {"result": "defects"}
    assert data["cg.retries.total"][0][0] == {"component": "a2a", "error_code": "A2A_UNREACHABLE"}
    assert data["cg.rag.empty"][0][1] == 1
    assert data["cg.webhook.events"][0][0] == {"event": "pull_request", "outcome": "bad_signature"}
    assert data["cg.feedback.total"][0][0] == {"type": "false_positive"}
    assert data["cg.errors.total"][0][0] == {"service": "orchestrator", "code": "SCAN_TIMEOUT"}
    # no high-cardinality dimension anywhere (section 7.12)
    for points in data.values():
        for attrs, _ in points:
            assert not {"scan_id", "file_path", "user", "repo"} & set(attrs)


def test_error_taxonomy_classifies_exceptions_and_a2a_text():
    from common.errors import CodedError, ErrorCode, classify

    assert classify(CodedError(ErrorCode.BUDGET_EXCEEDED, "x")) == ErrorCode.BUDGET_EXCEEDED
    assert classify("scan: [A2A_UNREACHABLE] scanner-agent unreachable") == "A2A_UNREACHABLE"
    assert classify("prepare_repo: time budget exceeded") == ErrorCode.SCAN_TIMEOUT
    assert classify(TimeoutError("read timed out")) == ErrorCode.TOOL_TIMEOUT

    class RateLimitError(Exception):
        pass

    assert classify(RateLimitError("Error code: 429")) == ErrorCode.LLM_RATE_LIMIT
    assert classify(RuntimeError("AOAI_ENDPOINT is not set")) == ErrorCode.CONFIG_ERROR

    class AuthenticationError(Exception):
        pass

    openai_401 = AuthenticationError("Error code: 401 - invalid subscription key")
    assert classify(openai_401) == ErrorCode.CONFIG_ERROR  # not A2A_AUTH
    assert classify("TokenError: bad signature on A2A token") == ErrorCode.A2A_AUTH
    assert classify(ValueError("something odd")) == ErrorCode.INTERNAL_ERROR


def test_log_lines_carry_service_event_and_trace_id(monkeypatch):
    import json
    import logging

    from opentelemetry.sdk.trace import TracerProvider

    from common.logging import JsonFormatter

    monkeypatch.setenv("OTEL_SERVICE_NAME", "scanner-agent")
    tracer = TracerProvider().get_tracer("t")
    record = logging.LogRecord("x", logging.INFO, __file__, 1, "scan.completed", None, None)
    with tracer.start_as_current_span("s") as sp:
        line = json.loads(JsonFormatter().format(record))
    assert line["service"] == "scanner-agent" and line["event"] == "scan.completed"
    assert line["trace_id"] == format(sp.get_span_context().trace_id, "032x")


def test_ready_endpoint_reports_each_check(monkeypatch):
    import asyncio

    from common import readiness

    async def ok():
        return None

    async def bad():
        raise ConnectionError("refused")

    good, results = asyncio.run(readiness.run_checks({"a": ok, "b": None}))
    assert good and set(results) == {"a"}
    good, results = asyncio.run(readiness.run_checks({"a": ok, "b": bad}))
    assert not good and results["b"]["status"] == "fail"
    assert "ConnectionError" in results["b"]["reason"]


def test_configure_without_destinations_is_a_no_op(monkeypatch):
    for var in (
        "APPLICATIONINSIGHTS_CONNECTION_STRING",
        "METRICS_PORT",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
    ):
        monkeypatch.delenv(var, raising=False)
    assert telemetry.configure_telemetry("unit-test-service") is False


def test_mcp_tool_calls_are_timed_and_keep_their_schema(monkeypatch):
    import asyncio

    from common import telemetry
    from mcp_servers.server_base import build_server

    calls = []
    monkeypatch.setattr(telemetry, "record_mcp_call", lambda *a: calls.append((a[0], a[1], a[3])))
    server = build_server("test-mcp", "test", default_port=8199)

    @server.tool()
    def add(a: int, b: int = 1) -> int:
        """Add two numbers."""
        return a + b

    @server.tool()
    async def boom(x: str) -> str:
        raise ValueError("no")

    assert add(2) == 3  # the module keeps the plain function
    tools = {t.name: t for t in asyncio.run(server.list_tools())}
    assert set(tools["add"].inputSchema["properties"]) == {"a", "b"}
    asyncio.run(server.call_tool("add", {"a": 2, "b": 5}))
    with pytest.raises(Exception):  # noqa: B017 - FastMCP wraps the tool error
        asyncio.run(server.call_tool("boom", {"x": "y"}))
    assert ("test-mcp", "add", True) in calls
    assert ("test-mcp", "boom", False) in calls


def test_alert_counters_exist_at_zero_and_webhook_events_are_bounded(reader):
    telemetry.prime_counters("orchestrator")
    telemetry.record_webhook("totally-made-up-event-1234", "bad_signature")
    data = collect(reader)
    outcomes = {(a["event"], a["outcome"]): v for a, v in data["cg.webhook.events"]}
    assert ("pull_request", "bad_signature") in outcomes  # exists before any event
    assert outcomes[("other", "bad_signature")] >= 1  # unknown names fold into "other"
    assert not any("made-up" in e for e, _ in outcomes)
    decisions = {a["decision"] for a, _ in data["cg.pr.decisions"]}
    assert {"approve", "warn", "block", "override", "fail_closed"} <= decisions


def test_security_events_counter(reader):
    telemetry.record_security_event("prompt_injection_suspected")
    telemetry.record_security_event("made-up")  # unknown kinds collapse to one series
    points = collect(reader)["cg.security.events"]
    assert ({"type": "prompt_injection_suspected"}, 1) in points
    assert ({"type": "other"}, 1) in points
