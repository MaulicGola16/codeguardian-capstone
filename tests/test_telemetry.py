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


def test_scan_and_agent_metrics(reader):
    telemetry.record_scan(
        mode="pr",
        status="completed",
        decision="block",
        seconds=12.5,
        findings=[{"severity": "critical", "category": "vulnerability"}],
        rejected=2,
    )
    telemetry.record_agent_usage(
        "scanner-agent", "scan_files", {"input_tokens": 1000, "output_tokens": 200, "tool_calls": 7}
    )
    data = collect(reader)
    assert data["codeguardian.scans"][0] == (
        {"mode": "pr", "status": "completed", "decision": "block"},
        1,
    )
    assert data["codeguardian.findings"][0][0] == {
        "severity": "critical",
        "category": "vulnerability",
    }
    assert data["codeguardian.validator.rejected"][0][1] == 2
    tokens = {p[0]["kind"]: p[1] for p in data["codeguardian.llm.tokens"]}
    assert tokens == {"input": 1000, "output": 200}
    assert data["codeguardian.tool.calls"][0][1] == 7
    cost = data["codeguardian.llm.cost_usd"][0][1]
    assert cost == pytest.approx((1000 * 0.40 + 200 * 1.60) / 1_000_000)
    assert data["codeguardian.scan.duration"][0][0]["decision"] == "block"


def test_configure_without_connection_string_is_a_no_op(monkeypatch):
    monkeypatch.delenv("APPLICATIONINSIGHTS_CONNECTION_STRING", raising=False)
    assert telemetry.configure_telemetry("unit-test-service") is False
