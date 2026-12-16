# CodeGuardian AI: query pack (PromQL and LogQL)

The six reference queries of the project document (section 7.10), written for the
Prometheus/Loki/Tempo stack the trainer asked for, plus our own. Paste into Grafana →
Explore (data source in brackets). Metric names: Prometheus form of the catalogue in
`common/telemetry.py` (dots become underscores; counters end in `_total`).

## Reference queries (7.10)

**1. Scan duration over time** (Prometheus)
```promql
histogram_quantile(0.5,  sum by (le) (rate(cg_scan_duration_ms_bucket[15m])))
histogram_quantile(0.95, sum by (le) (rate(cg_scan_duration_ms_bucket[15m])))
```

**2. Failure rate per service** (Prometheus)
```promql
sum by (service) (rate(http_server_duration_milliseconds_count{http_status_code=~"5.."}[15m]))
  / sum by (service) (rate(http_server_duration_milliseconds_count[15m]))
```

**3. Top errors in the last 24 hours** (Prometheus, and the log lines in Loki)
```promql
topk(10, sum by (code, service) (increase(cg_errors_total[24h])))
```
```logql
topk(10, sum by (error_code, service) (count_over_time({job="codeguardian", error_code!=""}[24h])))
```

**4. Everything that happened in one scan** (Loki; replace the id)
```logql
{job="codeguardian"} | scan_id="scan-7bd6f798fa37"
```
and its trace (Tempo, TraceQL):
```traceql
{ span.cg.scan_id = "scan-7bd6f798fa37" }
```

**5. Console errors of one container** (Loki)
```logql
{job="codeguardian", service="orchestrator", level="ERROR"}
```

**6. Tokens by deployment per day** (Prometheus)
```promql
sum by (deployment) (increase(cg_llm_tokens_total[1d]))
```

## Our own

**7. Slowest agent step (p95, last hour)**
```promql
topk(5, histogram_quantile(0.95, sum by (le, agent, step) (rate(cg_step_duration_ms_bucket[1h]))))
```

**8. Most frequent tool errors**
```promql
topk(5, sum by (tool) (increase(cg_tool_calls_total{status="error"}[24h])))
```

**9. Scans per repository** (Loki: repository is a log field, never a metric label)
```logql
sum by (repository) (count_over_time({job="codeguardian", service="orchestrator"} | json | event="finding.reported" [24h]))
```

**10. Estimated cost per scan (last 24 hours)**
```promql
sum(increase(cg_llm_cost_usd_total[24h])) / sum(increase(cg_scans_total[24h]))
```

**11. Webhook deliveries by outcome**
```promql
sum by (outcome) (increase(cg_webhook_events_total[1h]))
```

**12. Slowest spans of one scan** (Tempo, TraceQL)
```traceql
{ span.cg.scan_id = "scan-7bd6f798fa37" && duration > 10s }
```

**13. Prompt-injection attempts in scanned code** (security events; file, pattern kinds
and line numbers only, never the text)
```logql
{job="codeguardian"} |= "security event" | json | security_event="prompt_injection_suspected"
```
```promql
sum(increase(cg_security_events_total{type="prompt_injection_suspected"}[24h]))
```
