"""Generate the five CodeGuardian Grafana dashboards (project document v1.1, section 7.6).

    python monitoring/grafana/build_dashboards.py

Writes monitoring/grafana/dashboards/codeguardian/*.json, which Grafana provisions at
start-up. Each dashboard puts the "is it healthy?" numbers at the top, uses the same
green/amber/red thresholds, and has a time range and a service filter (section 7.6): every
cg_* metric selector and every CodeGuardian log stream gets service=~"$service" when the
board is written (scope_to_service); "All" matches everything. Metric names: common/telemetry.py; HTTP metrics come from the OpenTelemetry
ASGI instrumentation; container metrics from cAdvisor; VM metrics from node-exporter.
"""

# ruff: noqa: E501  (PromQL / LogQL queries read better unwrapped)
from __future__ import annotations

import json
import re
from pathlib import Path

OUT = Path(__file__).parent / "dashboards" / "codeguardian"
PROM = {"type": "prometheus", "uid": "prometheus"}
LOKI = {"type": "loki", "uid": "loki"}
TEMPO = {"type": "tempo", "uid": "tempo"}
HTTP = "http_server_duration_milliseconds"  # OpenTelemetry ASGI server histogram
CG_LOGS = '{job="codeguardian"}'

GREEN, AMBER, RED = "green", "#f5a524", "red"


def steps(*pairs):
    """Threshold steps: (value or None, colour)."""
    return {"mode": "absolute", "steps": [{"value": v, "color": c} for v, c in pairs]}


def prom(expr, legend="", instant=False, fmt="time_series", ref="A"):
    t = {"datasource": PROM, "expr": expr, "legendFormat": legend, "refId": ref}
    if instant:
        t.update({"instant": True, "range": False})
    if fmt != "time_series":
        t["format"] = fmt
    return t


def loki(expr, ref="A", qtype="range", legend=""):
    return {
        "datasource": LOKI,
        "expr": expr,
        "refId": ref,
        "queryType": qtype,
        "legendFormat": legend,
    }


class Board:
    def __init__(self, uid, title, description, variables=()):
        self.uid, self.title, self.description = uid, title, description
        self.panels: list[dict] = []
        self.x = self.y = 0
        self.row_h = 0
        self.variables = list(variables)
        self.pid = 0

    def _place(self, w, h):
        if self.x + w > 24:
            self.x, self.y = 0, self.y + self.row_h
            self.row_h = 0
        pos = {"x": self.x, "y": self.y, "w": w, "h": h}
        self.x += w
        self.row_h = max(self.row_h, h)
        return pos

    def row(self, title):
        if self.x:
            self.x, self.y, self.row_h = 0, self.y + self.row_h, 0
        self.pid += 1
        self.panels.append(
            {
                "type": "row",
                "title": title,
                "id": self.pid,
                "collapsed": False,
                "gridPos": {"x": 0, "y": self.y, "w": 24, "h": 1},
                "panels": [],
            }
        )
        self.y += 1

    def add(
        self,
        ptype,
        title,
        targets,
        w=8,
        h=8,
        desc="",
        unit=None,
        thresholds=None,
        options=None,
        field=None,
        ds=PROM,
        overrides=None,
    ):
        self.pid += 1
        defaults = {"unit": unit} if unit else {}
        if thresholds:
            defaults["thresholds"] = thresholds
            defaults["color"] = {"mode": "thresholds"}
        if field:
            defaults.update(field)
        self.panels.append(
            {
                "type": ptype,
                "title": title,
                "description": desc,
                "id": self.pid,
                "datasource": ds,
                "gridPos": self._place(w, h),
                "targets": targets,
                "fieldConfig": {"defaults": defaults, "overrides": overrides or []},
                "options": options or {},
            }
        )

    def stat(self, title, expr, unit=None, thresholds=None, desc="", w=6, decimals=None):
        field = {"decimals": decimals} if decimals is not None else None
        self.add(
            "stat",
            title,
            [prom(expr, instant=True)],
            w=w,
            h=4,
            desc=desc,
            unit=unit,
            thresholds=thresholds or steps((None, "blue")),
            field=field,
            options={
                "colorMode": "background",
                "graphMode": "none",
                "textMode": "value",
                "reduceOptions": {"calcs": ["lastNotNull"]},
            },
        )

    def ts(self, title, targets, unit=None, w=12, h=8, desc="", stack=False, bars=False):
        field = {
            "custom": {
                "drawStyle": "bars" if bars else "line",
                "fillOpacity": 25 if (stack or bars) else 8,
                "stacking": {"mode": "normal" if stack else "none"},
                "lineWidth": 2,
                "showPoints": "never",
                "spanNulls": True,
            }
        }
        self.add(
            "timeseries",
            title,
            targets,
            w=w,
            h=h,
            desc=desc,
            unit=unit,
            field=field,
            options={
                "legend": {"displayMode": "list", "placement": "bottom"},
                "tooltip": {"mode": "multi"},
            },
        )

    def bar(self, title, expr, legend, unit=None, w=12, h=8, desc="", thresholds=None):
        self.add(
            "bargauge",
            title,
            [prom(expr, legend, instant=True)],
            w=w,
            h=h,
            desc=desc,
            unit=unit,
            thresholds=thresholds or steps((None, "blue")),
            options={
                "orientation": "horizontal",
                "displayMode": "gradient",
                "reduceOptions": {"calcs": ["lastNotNull"]},
                "showUnfilled": True,
            },
        )

    def pie(self, title, expr, legend, w=8, h=8, desc=""):
        self.add(
            "piechart",
            title,
            [prom(expr, legend, instant=True)],
            w=w,
            h=h,
            desc=desc,
            options={
                "pieType": "donut",
                "legend": {"displayMode": "table", "placement": "right", "values": ["value"]},
                "reduceOptions": {"calcs": ["lastNotNull"]},
            },
        )

    def logs(self, title, expr, w=24, h=10, desc=""):
        self.add(
            "logs",
            title,
            [loki(expr)],
            w=w,
            h=h,
            desc=desc,
            ds=LOKI,
            options={
                "showTime": True,
                "wrapLogMessage": True,
                "sortOrder": "Descending",
                "enableLogDetails": True,
                "prettifyLogMessage": False,
            },
        )

    def table(self, title, targets, w=12, h=8, desc="", ds=PROM, transformations=None):
        self.add(
            "table",
            title,
            targets,
            w=w,
            h=h,
            desc=desc,
            ds=ds,
            options={"showHeader": True, "cellHeight": "sm"},
        )
        if transformations:
            self.panels[-1]["transformations"] = transformations

    def json(self):
        if any(v["name"] == "service" for v in self.variables):
            scope_to_service(self.panels)
        return {
            "uid": self.uid,
            "title": self.title,
            "description": self.description,
            "tags": ["codeguardian"],
            "timezone": "browser",
            "schemaVersion": 39,
            "version": 1,
            "editable": True,
            "refresh": "30s",
            "time": {"from": "now-6h", "to": "now"},
            "templating": {"list": self.variables},
            "links": [
                {
                    "title": "CodeGuardian dashboards",
                    "type": "dashboards",
                    "tags": ["codeguardian"],
                    "asDropdown": True,
                    "includeVars": False,
                    "keepTime": True,
                }
            ],
            "panels": self.panels,
        }


_CG_METRIC = re.compile(r"\b(cg_[a-z0-9_]+)(\{([^}]*)\})?")
_CG_STREAM = re.compile(r'\{job="codeguardian"([^}]*)\}')
SERVICE_MATCHER = 'service=~"$service"'


def _scope_promql(expr: str) -> str:
    def add(m):
        name, labels = m.group(1), m.group(3)
        if labels is None:
            return f"{name}{{{SERVICE_MATCHER}}}"
        if "service" in labels:
            return m.group(0)
        return (
            f"{name}{{{labels}, {SERVICE_MATCHER}}}"
            if labels.strip()
            else f"{name}{{{SERVICE_MATCHER}}}"
        )

    return _CG_METRIC.sub(add, expr)


def _scope_logql(expr: str) -> str:
    def add(m):
        rest = m.group(1)
        return (
            m.group(0) if "service" in rest else f'{{job="codeguardian"{rest}, {SERVICE_MATCHER}}}'
        )

    return _CG_STREAM.sub(add, expr)


def scope_to_service(panels: list[dict]) -> None:
    """Apply the dashboard's service filter to CodeGuardian metrics and logs."""
    for panel in panels:
        for t in panel.get("targets", []):
            if "expr" not in t:
                continue
            uid = t.get("datasource", {}).get("uid")
            if uid == "prometheus":
                t["expr"] = _scope_promql(t["expr"])
            elif uid == "loki":
                t["expr"] = _scope_logql(t["expr"])


SERVICE_VAR = {
    "name": "service",
    "label": "Service",
    "type": "query",
    "datasource": PROM,
    "query": {"query": 'label_values(up{job="codeguardian"}, service)', "refId": "v"},
    "refresh": 2,
    "includeAll": True,
    "allValue": ".*",
    "multi": True,
    "current": {"text": "All", "value": "$__all"},
}
PCT_OK = steps((None, RED), (0.95, AMBER), (0.99, GREEN))
PCT_BAD = steps((None, GREEN), (0.02, AMBER), (0.05, RED))


def platform() -> Board:
    b = Board(
        "cg-platform",
        "1. Platform Health",
        "For engineers on call: are the containers, services and VM healthy?",
        [SERVICE_VAR],
    )
    b.row("Is it healthy?")
    b.stat(
        "Services up",
        'count(up{job="codeguardian"} == 1)',
        thresholds=steps((None, RED), (9, GREEN)),
        desc="Application services exposing metrics (9 expected).",
    )
    b.stat(
        "Availability probes OK",
        'avg(probe_success{job="availability"})',
        unit="percentunit",
        thresholds=PCT_OK,
        desc="Share of /health probes succeeding right now.",
    )
    b.stat(
        "Request failure rate (5 min)",
        f'sum(rate({HTTP}_count{{http_status_code=~"5.."}}[5m])) / clamp_min(sum(rate({HTTP}_count[5m])), 1e-9)',
        unit="percentunit",
        thresholds=PCT_BAD,
    )
    b.stat(
        "Container restarts (1 h)",
        'sum(changes(container_start_time_seconds{name=~"codeguardian-.+"}[1h]))',
        thresholds=steps((None, GREEN), (1, AMBER), (4, RED)),
    )
    b.row("Service level objectives (section 7.8)")
    for title, rec, target in [
        ("Availability (30 d) · target 99%", "cg:availability:ratio_30d", 0.99),
        ("PR decided ≤ 5 min (30 d) · target 95%", "cg:pr_decision_within_5m:ratio_30d", 0.95),
        ("Scans without system error (7 d) · 95%", "cg:scans_without_system_error:ratio_7d", 0.95),
        ("Reports passing validation (7 d) · 98%", "cg:reports_passing:ratio_7d", 0.98),
        ("LLM calls succeeding (7 d) · 99%", "cg:llm_calls_succeeding:ratio_7d", 0.99),
    ]:
        b.stat(
            title,
            rec,
            unit="percentunit",
            w=4,
            thresholds=steps((None, RED), (target - 0.02, AMBER), (target, GREEN)),
            decimals=1,
        )
    b.row("Containers (cAdvisor)")
    b.ts(
        "CPU per container",
        [
            prom(
                'sum by (name) (rate(container_cpu_usage_seconds_total{name=~"codeguardian-.+"}[5m]))',
                "{{name}}",
            )
        ],
        unit="percentunit",
        w=12,
    )
    b.ts(
        "Memory per container",
        [
            prom(
                'sum by (name) (container_memory_working_set_bytes{name=~"codeguardian-.+"})',
                "{{name}}",
            )
        ],
        unit="bytes",
        w=12,
    )
    b.ts(
        "Restarts per container",
        [
            prom(
                'sum by (name) (changes(container_start_time_seconds{name=~"codeguardian-.+"}[15m]))',
                "{{name}}",
            )
        ],
        w=12,
        bars=True,
    )
    b.ts(
        "Network per container (rx)",
        [
            prom(
                'sum by (name) (rate(container_network_receive_bytes_total{name=~"codeguardian-.+"}[5m]))',
                "{{name}}",
            )
        ],
        unit="Bps",
        w=12,
    )
    b.row("Requests and availability")
    b.ts(
        "Request rate per service",
        [prom(f'sum by (service) (rate({HTTP}_count{{service=~"$service"}}[5m]))', "{{service}}")],
        unit="reqps",
        w=12,
    )
    b.ts(
        "Failure rate per service",
        [
            prom(
                f'sum by (service) (rate({HTTP}_count{{service=~"$service",http_status_code=~"5.."}}[5m])) '
                f'/ clamp_min(sum by (service) (rate({HTTP}_count{{service=~"$service"}}[5m])), 1e-9)',
                "{{service}}",
            )
        ],
        unit="percentunit",
        w=12,
    )
    b.add(
        "state-timeline",
        "Availability probes (/health)",
        [prom('probe_success{job="availability"}', "{{service}}")],
        w=12,
        h=8,
        thresholds=steps((None, RED), (1, GREEN)),
        field={
            "mappings": [{"type": "value", "options": {"0": {"text": "down"}, "1": {"text": "up"}}}]
        },
        options={"showValue": "never", "mergeValues": True},
    )
    b.table(
        "Status codes by service (1 h)",
        [
            prom(
                f"sum by (service, http_status_code) (increase({HTTP}_count[1h]))",
                fmt="table",
                instant=True,
            )
        ],
        w=12,
        transformations=[{"id": "organize", "options": {"excludeByName": {"Time": True}}}],
    )
    b.row("Application map (from traces)")
    b.add(
        "nodeGraph",
        "Service graph: who calls whom",
        [{"datasource": TEMPO, "queryType": "serviceMap", "refId": "A"}],
        w=24,
        h=12,
        ds=TEMPO,
        desc="Built by Tempo from the spans of every scan (the application map).",
    )
    b.row("Virtual machine (node-exporter)")
    b.stat(
        "VM CPU used",
        '1 - avg(rate(node_cpu_seconds_total{mode="idle"}[5m]))',
        unit="percentunit",
        thresholds=steps((None, GREEN), (0.7, AMBER), (0.9, RED)),
    )
    b.stat(
        "VM memory used",
        "1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes",
        unit="percentunit",
        thresholds=steps((None, GREEN), (0.8, AMBER), (0.92, RED)),
    )
    b.stat(
        "VM disk used (/)",
        '1 - node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"}',
        unit="percentunit",
        thresholds=steps((None, GREEN), (0.8, AMBER), (0.9, RED)),
    )
    b.stat(
        "VM load (1 min)",
        "node_load1",
        thresholds=steps((None, GREEN), (2, AMBER), (4, RED)),
        decimals=2,
    )
    return b


def agents() -> Board:
    b = Board(
        "cg-agents",
        "2. Agent Performance",
        "For engineers and trainers: how fast and how reliably do the agents work?",
        [SERVICE_VAR],
    )
    b.row("Is it healthy?")
    b.stat("Scans (range)", "sum(increase(cg_scans_total[$__range]))", decimals=0)
    b.stat(
        "Scan success rate",
        'sum(increase(cg_scans_total{status="ok"}[$__range])) / clamp_min(sum(increase(cg_scans_total[$__range])), 1)',
        unit="percentunit",
        thresholds=PCT_OK,
    )
    b.stat(
        "p95 scan duration",
        "histogram_quantile(0.95, sum by (le) (increase(cg_scan_duration_ms_bucket[$__range])))",
        unit="ms",
        thresholds=steps((None, GREEN), (180000, AMBER), (300000, RED)),
    )
    b.stat(
        "Validator rejection rate",
        "sum(increase(cg_validator_rejected_total[$__range])) / clamp_min(sum(increase(cg_validator_rejected_total[$__range])) + sum(increase(cg_findings_total[$__range])), 1)",
        unit="percentunit",
        desc="Candidates rejected / (rejected + reported).",
    )
    b.row("Scans")
    b.ts(
        "Scans per hour by mode and status",
        [prom("sum by (mode, status) (increase(cg_scans_total[1h]))", "{{mode}} · {{status}}")],
        bars=True,
        stack=True,
    )
    b.ts(
        "Scan duration p50 / p95",
        [
            prom(
                "histogram_quantile(0.5, sum by (le) (rate(cg_scan_duration_ms_bucket[30m])))",
                "p50",
            ),
            prom(
                "histogram_quantile(0.95, sum by (le) (rate(cg_scan_duration_ms_bucket[30m])))",
                "p95",
                ref="B",
            ),
        ],
        unit="ms",
    )
    b.row("Agent steps and tools")
    b.bar(
        "Slowest steps (p95, range)",
        "histogram_quantile(0.95, sum by (le, agent, step) (increase(cg_step_duration_ms_bucket[$__range])))",
        "{{agent}} · {{step}}",
        unit="ms",
        thresholds=steps((None, GREEN), (30000, AMBER), (60000, RED)),
    )
    b.ts(
        "Agent tasks by agent",
        [prom("sum by (agent, status) (rate(cg_agent_tasks_total[5m]))", "{{agent}} · {{status}}")],
        unit="ops",
    )
    b.bar(
        "Tool-call success rate by tool",
        'sum by (tool) (increase(cg_tool_calls_total{status="ok"}[$__range])) / clamp_min(sum by (tool) (increase(cg_tool_calls_total[$__range])), 1)',
        "{{tool}}",
        unit="percentunit",
        thresholds=PCT_OK,
    )
    b.bar(
        "Tool p95 duration by tool",
        "histogram_quantile(0.95, sum by (le, tool) (increase(cg_tool_duration_ms_bucket[$__range])))",
        "{{tool}}",
        unit="ms",
    )
    b.row("Retries, loops and validation")
    b.ts(
        "Retries by component and code",
        [
            prom(
                "sum by (component, error_code) (increase(cg_retries_total[15m]))",
                "{{component}} · {{error_code}}",
            )
        ],
        bars=True,
        w=8,
    )
    b.ts(
        "Timeouts (scans)",
        [prom('sum(increase(cg_scans_total{status="timeout"}[15m]))', "timed out")],
        bars=True,
        w=8,
    )
    b.ts(
        "Report validation: approved vs defects",
        [prom("sum by (result) (increase(cg_report_validation_total[15m]))", "{{result}}")],
        bars=True,
        w=8,
    )
    b.ts(
        "MCP tool calls served by server",
        [prom("sum by (server, status) (rate(cg_mcp_calls_total[5m]))", "{{server}} · {{status}}")],
        unit="ops",
        w=24,
    )
    return b


def llm() -> Board:
    b = Board(
        "cg-llm",
        "3. LLM Usage and Cost",
        "For the tech lead and finance: tokens, cost, model latency and errors.",
        [SERVICE_VAR],
    )
    b.row("Is it healthy?")
    b.stat(
        "Tokens (range)", "sum(increase(cg_llm_tokens_total[$__range]))", unit="short", decimals=0
    )
    b.stat(
        "Estimated cost (range)",
        "sum(increase(cg_llm_cost_usd_total[$__range]))",
        unit="currencyUSD",
        decimals=3,
    )
    b.stat(
        "Cost per scan",
        "sum(increase(cg_llm_cost_usd_total[$__range])) / clamp_min(sum(increase(cg_scans_total[$__range])), 1)",
        unit="currencyUSD",
        decimals=4,
        thresholds=steps((None, GREEN), (0.1, AMBER), (0.2, RED)),
    )
    b.stat(
        "Tokens per scan (p95)",
        "histogram_quantile(0.95, sum by (le) (increase(cg_scan_tokens_bucket[$__range])))",
        thresholds=steps((None, GREEN), (300000, AMBER), (400000, RED)),
        desc="Budget: 400,000 tokens per scan.",
    )
    b.row("Tokens and cost")
    b.ts(
        "Tokens by agent and kind",
        [prom("sum by (agent, kind) (rate(cg_llm_tokens_total[5m]))", "{{agent}} · {{kind}}")],
        unit="short",
        stack=True,
    )
    b.ts(
        "Estimated cost per hour",
        [prom("sum(increase(cg_llm_cost_usd_total[1h]))", "USD per hour")],
        unit="currencyUSD",
        bars=True,
    )
    b.add(
        "gauge",
        "Monthly LLM cost vs 20 USD budget",
        [prom("sum(increase(cg_llm_cost_usd_total[30d]))", instant=True)],
        w=8,
        h=8,
        unit="currencyUSD",
        thresholds=steps((None, GREEN), (16, AMBER), (20, RED)),
        field={"min": 0, "max": 20},
        options={"showThresholdMarkers": True},
    )
    b.pie(
        "Tokens by deployment",
        "sum by (deployment) (increase(cg_llm_tokens_total[$__range]))",
        "{{deployment}}",
    )
    b.pie(
        "Tokens by agent", "sum by (agent) (increase(cg_llm_tokens_total[$__range]))", "{{agent}}"
    )
    b.row("Model reliability and retrieval")
    b.ts(
        "Model latency p50 / p95 by agent",
        [
            prom(
                "histogram_quantile(0.5, sum by (le, agent) (rate(cg_llm_latency_ms_bucket[10m])))",
                "p50 {{agent}}",
            ),
            prom(
                "histogram_quantile(0.95, sum by (le, agent) (rate(cg_llm_latency_ms_bucket[10m])))",
                "p95 {{agent}}",
                ref="B",
            ),
        ],
        unit="ms",
    )
    b.ts(
        "429 and timeout rate",
        [
            prom(
                'sum(rate(cg_llm_errors_total{code="429"}[10m])) / clamp_min(sum(rate(cg_llm_latency_ms_count[10m])), 1e-9)',
                "429",
            ),
            prom(
                'sum(rate(cg_llm_errors_total{code="timeout"}[10m])) / clamp_min(sum(rate(cg_llm_latency_ms_count[10m])), 1e-9)',
                "timeout",
                ref="B",
            ),
        ],
        unit="percentunit",
    )
    b.ts(
        "RAG latency p95",
        [
            prom(
                "histogram_quantile(0.95, sum by (le) (rate(cg_rag_latency_ms_bucket[15m])))", "p95"
            )
        ],
        unit="ms",
        w=12,
    )
    b.ts(
        "RAG empty-result rate",
        [
            prom(
                "sum(rate(cg_rag_empty_total[15m])) / clamp_min(sum(rate(cg_rag_latency_ms_count[15m])), 1e-9)",
                "empty",
            )
        ],
        unit="percentunit",
        w=12,
    )
    return b


def gate() -> Board:
    b = Board(
        "cg-gate",
        "4. PR Gate and Quality",
        "For tech leads and managers: decisions, time to decision and code quality trends.",
        [SERVICE_VAR],
    )
    b.row("Is it healthy?")
    b.stat("PRs scanned (range)", 'sum(increase(cg_scans_total{mode="pr"}[$__range]))', decimals=0)
    b.stat(
        "Block rate",
        'sum(increase(cg_pr_decisions_total{decision="block"}[$__range])) / clamp_min(sum(increase(cg_pr_decisions_total{decision=~"approve|warn|block"}[$__range])), 1)',
        unit="percentunit",
    )
    b.stat(
        "Overrides (range)",
        'sum(increase(cg_pr_decisions_total{decision="override"}[$__range]))',
        decimals=0,
        thresholds=steps((None, GREEN), (1, AMBER)),
    )
    b.stat(
        "Time to decision p95",
        "histogram_quantile(0.95, sum by (le) (increase(cg_pr_time_to_decision_ms_bucket[$__range])))",
        unit="ms",
        thresholds=steps((None, GREEN), (180000, AMBER), (300000, RED)),
        desc="Target: within 5 minutes.",
    )
    b.row("Decisions")
    b.pie(
        "Decisions (range)",
        "sum by (decision) (increase(cg_pr_decisions_total[$__range]))",
        "{{decision}}",
    )
    b.ts(
        "Decisions over time",
        [prom("sum by (decision) (increase(cg_pr_decisions_total[1h]))", "{{decision}}")],
        bars=True,
        stack=True,
        w=16,
    )
    b.ts(
        "Time to decision p50 / p95",
        [
            prom(
                "histogram_quantile(0.5, sum by (le) (rate(cg_pr_time_to_decision_ms_bucket[1h])))",
                "p50",
            ),
            prom(
                "histogram_quantile(0.95, sum by (le) (rate(cg_pr_time_to_decision_ms_bucket[1h])))",
                "p95",
                ref="B",
            ),
        ],
        unit="ms",
        w=12,
    )
    b.ts(
        "Webhook deliveries by outcome",
        [prom("sum by (outcome) (increase(cg_webhook_events_total[15m]))", "{{outcome}}")],
        bars=True,
        w=12,
    )
    b.row("Quality")
    b.pie(
        "Findings by severity (range)",
        "sum by (severity) (increase(cg_findings_total[$__range]))",
        "{{severity}}",
    )
    b.pie(
        "Findings by category (range)",
        "sum by (category) (increase(cg_findings_total[$__range]))",
        "{{category}}",
    )
    b.pie(
        "New / existing / fixed (range)",
        "sum by (change) (increase(cg_findings_changes_total[$__range]))",
        "{{change}}",
    )
    b.stat(
        "False-positive feedback rate",
        'sum(increase(cg_feedback_total{type="false_positive"}[$__range])) / clamp_min(sum(increase(cg_findings_total[$__range])), 1)',
        unit="percentunit",
        w=8,
        desc="Findings developers marked as false positives, per finding reported.",
    )
    b.ts(
        "Developer feedback by type",
        [prom("sum by (type) (increase(cg_feedback_total[1h]))", "{{type}}")],
        bars=True,
        w=16,
    )
    b.table(
        "Top vulnerable files (critical/major, range)",
        [
            loki(
                'topk(10, sum by (file) (count_over_time({job="codeguardian", service="orchestrator"} | json | event="finding.reported" '
                '| severity=~"critical|major" [$__range])))',
                qtype="instant",
            )
        ],
        w=24,
        ds=LOKI,
        desc="From the finding.reported log lines (file paths are log data, never metric dimensions).",
    )
    return b


def errors() -> Board:
    scan_var = {
        "name": "scan_id",
        "label": "scan id",
        "type": "textbox",
        "query": "",
        "current": {"text": "", "value": ""},
    }
    b = Board(
        "cg-errors",
        "5. Errors and Logs",
        "For everyone debugging: what failed, why, where; search one scan by its id.",
        [SERVICE_VAR, scan_var],
    )
    b.row("Is it healthy?")
    b.stat(
        "Errors (range)",
        "sum(increase(cg_errors_total[$__range]))",
        decimals=0,
        thresholds=steps((None, GREEN), (1, AMBER), (10, RED)),
    )
    b.stat(
        "Failed or timed-out scans (range)",
        'sum(increase(cg_scans_total{status=~"failed|timeout"}[$__range]))',
        decimals=0,
        thresholds=steps((None, GREEN), (1, AMBER), (4, RED)),
    )
    b.stat(
        "Fail-closed PR decisions (range)",
        'sum(increase(cg_pr_decisions_total{decision="fail_closed"}[$__range]))',
        decimals=0,
        thresholds=steps((None, GREEN), (1, AMBER), (3, RED)),
    )
    b.stat(
        "Webhook bad signatures (range)",
        'sum(increase(cg_webhook_events_total{outcome="bad_signature"}[$__range]))',
        decimals=0,
        thresholds=steps((None, GREEN), (1, AMBER), (6, RED)),
    )
    b.row("Errors by code (taxonomy, section 7.9)")
    b.bar(
        "Errors by code and service (range)",
        "sum by (code, service) (increase(cg_errors_total[$__range]))",
        "{{code}} · {{service}}",
        thresholds=steps((None, AMBER), (5, RED)),
    )
    b.ts(
        "Errors over time by code",
        [prom("sum by (code) (increase(cg_errors_total[15m]))", "{{code}}")],
        bars=True,
        stack=True,
    )
    b.row("Search one scan")
    b.table(
        "Traces for this scan id (click to open)",
        [
            {
                "datasource": TEMPO,
                "queryType": "traceql",
                "refId": "A",
                "limit": 20,
                "query": '{ span.cg.scan_id = "$scan_id" }',
            }
        ],
        ds=TEMPO,
        w=24,
        h=6,
        desc="Type a scan id in the box at the top.",
    )
    b.logs(
        "Logs for this scan id (all services)", '{job="codeguardian"} | scan_id="$scan_id"', h=12
    )
    b.row("Recent failures")
    b.logs(
        "Failed scans (with trace links)",
        '{job="codeguardian", service="orchestrator"} |= "scan.failed"',
        h=8,
    )
    b.logs("Recent ERROR logs", '{job="codeguardian", level="ERROR"}', h=10)
    b.table(
        "Top error codes in logs (range)",
        [
            loki(
                'sum by (error_code, service) (count_over_time({job="codeguardian", error_code!=""} [$__range]))',
                qtype="instant",
            )
        ],
        ds=LOKI,
        w=12,
    )
    b.logs(
        "Alerts received (Alertmanager to orchestrator)",
        '{job="codeguardian", service="orchestrator"} |= "alert.received"',
        w=12,
        h=8,
    )
    b.logs(
        "Security events: prompt injection in scanned code",
        '{job="codeguardian"} |= "security event"',
        h=6,
        desc="Scanned files whose text addresses the reviewing model (common/injection.py). "
        "Each line names the file, the pattern kinds and line numbers, never the text. "
        "Counter: cg_security_events_total.",
    )
    return b


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for board in (platform(), agents(), llm(), gate(), errors()):
        path = OUT / f"{board.uid}.json"
        path.write_text(json.dumps(board.json(), indent=1), encoding="utf-8")
        print(path.name, len(board.panels), "panels")


if __name__ == "__main__":
    main()
