# Monitoring and observability: what to show, and how to explain it

The v1.1 rubric gives monitoring **20 of 100 marks**:

| Area | Marks | Show it in |
|---|---|---|
| Telemetry and tracing | 5 | Tempo trace + service graph, Prometheus metrics |
| Structured logging and log queries | 3 | Loki logs by `scan_id`, query pack |
| Error tracking and health checks | 3 | Errors and Logs dashboard, error catalogue, `/health` `/ready` |
| Dashboards | 5 | The five Grafana dashboards with live data (+ 1860, 14282) |
| Alerts, SLOs and runbook | 2 | Alert rules, SLO tiles, Alerts page, runbook |
| Incident drill and review | 2 | Live fault injection + drill report |

Links (open only from your IP):
UI https://codeguard-maulic.westus.cloudapp.azure.com/ui/ ·
Grafana https://codeguard-maulic.westus.cloudapp.azure.com/grafana/

Part A is the checklist of what to show. Part B is an explanation you can say, section by
section. Part C covers the questions a grader is likely to ask.

---

## Part A: what to show

### 1. Telemetry and tracing (5 marks)

- [ ] **One trace per scan across every service.** Grafana → Explore → Tempo, TraceQL
  `{ span.cg.scan_id = "<scan id>" }`. Expand it: `scan.run` (or `webhook.github` /
  `pr.run`) → `workflow.node.*` → `agent.scan`, `agent.validate`, `agent.report`,
  `agent.validate_report`, `gate.decide` → `tool.call` / `mcp.tool`, `llm.call`,
  `rag.retrieve`.
- [ ] **Span attributes** on an `llm.call`: deployment, tokens in/out, status, and **no
  prompt text**. On the root span: `cg.scan_id`, repository, mode.
- [ ] **Application map**: Tempo → **Service graph** tab, or dashboard 1 panel
  *Service graph: who calls whom* (orchestrator → agents → MCP servers, with rates and
  errors).
- [ ] **Custom metrics** (catalogue 7.3): Prometheus or Grafana Explore, e.g.
  `cg_scans_total`, `cg_llm_tokens_total`, `cg_pr_decisions_total`. The full list is in
  `common/telemetry.py` (the docstring at the top).
- [ ] **Sampling**: 100% in the project (`OTEL_TRACES_SAMPLE_RATIO=1.0`); you would use
  about 10% in production (same setting, no code change).

### 2. Structured logging and log queries (3 marks)

- [ ] **One JSON object per line** with `ts`, `level`, `service`, `event`, `trace_id`,
  `scan_id`, `agent`, `step`, `tool`, `duration_ms`, `tokens_in/out`, `error_code`.
  Dashboard 5, *Logs for this scan id* (type a scan id in the box at the top).
- [ ] **Logs ↔ traces**: from a span in Tempo, jump to its logs; from a log line, open its
  trace (`trace_id`).
- [ ] **Query pack**: `monitoring/queries/query-pack.md`, the brief's six reference queries
  rewritten in PromQL/LogQL/TraceQL plus our own (slowest step, tool errors, scans per
  repository, cost per scan, webhook outcomes, slowest spans, prompt-injection events).
  Run one or two live in Grafana Explore.
- [ ] **Privacy**: secrets masked (`****`), no source code or prompts in logs; the
  prompt-injection security event logs the file and line numbers, never the text.
- [ ] **Retention**: 30 days for logs (Loki), metrics (Prometheus) and traces (Tempo).

### 3. Error tracking and health checks (3 marks)

- [ ] **Error taxonomy**: `monitoring/error_catalogue.md`, 13 codes (`LLM_RATE_LIMIT`,
  `LLM_TIMEOUT`, `TOOL_ERROR`, `TOOL_TIMEOUT`, `GITHUB_API_ERROR`,
  `WEBHOOK_BAD_SIGNATURE`, `SCAN_TIMEOUT`, `BUDGET_EXCEEDED`, `CONFIG_ERROR`, ...) with
  meaning, cause, retry and action.
- [ ] **Errors carry the code everywhere**: dashboard 5 *Errors by code and service*; a
  failed scan's log line and span have `error_code`; the run record stores `error_code`
  and `failed_step`.
- [ ] **Retries counted**: dashboard 2 *Retries by component and code*.
- [ ] **Health endpoints**: open `/health` and `/ready` on the VM. `/ready` lists Cosmos DB,
  the GitHub MCP server and all five agents.
- [ ] **Availability test**: dashboard 1 *Availability probes (/health)* (blackbox exporter
  probes every service every 15 s).

### 4. Dashboards (5 marks)

All five, with live data from at least 10 scans and 3 PRs, no empty panels:

| # | Dashboard | Point at |
|---|---|---|
| 1 | Platform Health | Services up, availability, failure rate, restarts; the five SLO tiles; CPU/memory per container; status codes; service graph; VM CPU/memory/disk |
| 2 | Agent Performance | Scan success rate, p95 scan duration, scans per hour by mode and status, slowest steps, tool success rate, retries, timeouts, validator rejection rate, report validation |
| 3 | LLM Usage and Cost | Tokens by agent and deployment, cost per scan, monthly cost vs the 20 USD budget, model latency p50/p95, 429/timeout rate, RAG latency and empty-result rate |
| 4 | PR Gate and Quality | PRs scanned, block rate, overrides, time to decision, decisions over time, findings by severity and category, new/existing/fixed, false-positive feedback rate, top vulnerable files |
| 5 | Errors and Logs | Errors by code, failed scans with trace links, recent ERROR logs, webhook bad signatures, log search by scan id, alerts received, security events |

- [ ] The **green/amber/red thresholds** on the top tiles (failure rate, scan success
  rate, p95 scan duration, time to decision, tokens per scan). Block rate is deliberately
  neutral (blue): a high block rate is not by itself a fault.
- [ ] The two **community dashboards** the trainer asked for: **1860** Node Exporter Full
  (the VM) and **14282** cAdvisor (every container).
- [ ] Answer the brief's test question live: *"What failed in the last hour, why, and for
  which repository?"* (dashboard 5 → failed scan → its trace → its logs).

### 5. Alerts, SLOs and runbook (2 marks)

- [ ] **Alert rules**: `monitoring/prometheus/rules/codeguardian.yml`, 14 rules: the 11 of
  section 7.7 (HighFailureRate, ScanDurationDegraded, ScansFailing, ContainerInstability,
  ServiceDown, LLMThrottling, TokenBudgetExceeded, WebhookBadSignatures,
  GateFailClosedSpike, ErrorSpike, LLMCostBudget) plus LLMErrors, MetricsTargetDown and
  VMDiskFilling, each with a severity and a runbook link.
- [ ] **Where alerts arrive**: Alertmanager → the orchestrator → UI **Alerts** page (and
  dashboard 5 *Alerts received*); e-mail or Teams when configured. The Azure budget alert
  stays in Azure.
- [ ] **SLOs**: the five tiles at the top of dashboard 1 (availability 99% / 30 d, PR
  decided within 5 min 95% / 30 d, scans without system error 95% / 7 d, reports passing
  validation 98% / 7 d, LLM calls succeeding 99% / 7 d), computed by Prometheus recording
  rules; the sixth, time to detect a drill incident ≤ 5 min, is in the drill report.
- [ ] **Runbook**: `monitoring/runbook.md`, one section per alert: meaning, confirm,
  mitigate, escalate to.

### 6. Incident drill and review (2 marks)

- [ ] **Live fault injection** (demo part 7): stop `analysis-mcp` on the VM → scans fail
  with a `TOOL_*` code → probes go red → **ServiceDown** fires (about 2.5 min) → follow the
  runbook → start it → alert resolves.
- [ ] **Drill report**: `evaluation/results/drill/drill-report.md`, the brief's four
  scenarios with injected / detected / resolved times:
  1 stop analysis-mcp → ServiceDown in 147 s; 3 ten forged webhooks → WebhookBadSignatures
  in 20 s; 4 scan time budget lowered → ScansFailing and GateFailClosedSpike in 90 s;
  2 wrong deployment name → LLMErrors (still to record).
- [ ] Screenshots per scenario: the alert, the dashboard panel and the trace.

### Screenshots to take (submission checklist)

1. Each of the five dashboards with live data (and 1860, 14282).
2. A full trace in Tempo and the service graph.
3. Loki logs filtered by one scan id.
4. Prometheus → Status → Targets (all up) and → Alerts (rules loaded). Prometheus is not
   public on the VM; open it through an SSH tunnel:
   `ssh -L 9090:localhost:9090 azureuser@codeguard-maulic.westus.cloudapp.azure.com`, then
   http://localhost:9090.
5. The UI Alerts page with a firing and a resolved alert.
6. For each drill scenario: alert, panel, trace.

---

## Part B: the explanation (what to say)

**Opening (30 s).** "Monitoring is about a fifth of this project, so I built it in from the
start. The trainer asked us not to use Azure Monitor, so everything runs in containers
next to the application on one Azure VM: Prometheus for metrics and alerts, Loki for
logs, Tempo for traces, Alertmanager for notifications and Grafana to see it all. Every
requirement in section 7 maps to an equivalent: Application Insights becomes
OpenTelemetry into Prometheus and Tempo, Log Analytics becomes Loki, Workbooks become
Grafana dashboards, the application map becomes Tempo's service graph, the availability
test becomes blackbox probes, and the action group becomes Alertmanager."

**The principle (20 s).** "Three signals, one story: metrics tell me something is wrong,
traces show where, logs explain why. All three share the same identifiers, the trace id
and the scan id, so I can move from one to the other in a click."

**Telemetry and tracing.** "Every service calls one shared setup function in
`common/telemetry.py`. A scan is one trace: the orchestrator creates the root span, and
every A2A, MCP, model and GitHub call passes the W3C `traceparent` header, so the scanner,
validator, report agents, the MCP servers and the model calls all join the same trace.
Here it is in Tempo: you can see the parallel scan branches, each tool call and each LLM
call with its tokens and latency, but never the prompt or the source code. Tempo also
builds the service graph from these spans, which is our application map. Next to traces
I export the custom metrics from section 7.3 under the same names: scans, durations,
findings by severity, tokens, cost, gate decisions, validator rejections, retries, RAG
latency and webhook events. Their labels are small fixed sets; scan ids and file paths
never become metric labels, so the number of series stays bounded."

**Logs.** "Every service writes one JSON object per line to standard output. The shared
log formatter adds the service, trace id and scan id automatically, so the code never passes
them by hand. Promtail ships the lines to Loki. If I type a scan id here, I get every log
line of that scan from every container, in order. Secrets are masked before they are
written, and source code and prompts are never logged. Even the prompt-injection
security event records only the file and line numbers. The query pack has the brief's
reference queries translated to PromQL, LogQL and TraceQL, plus our own."

**Errors and health.** "Errors are classified with a small taxonomy: 13 codes like
`LLM_RATE_LIMIT`, `TOOL_TIMEOUT` or `SCAN_TIMEOUT`, documented in the error catalogue with
cause and action. The code travels with the error: it is on the log line, on the span,
in the `cg.errors.total` metric and in the run record with the step that failed.
Transient errors are retried with backoff and each retry is counted; after the limit the
scan fails closed, so a PR is never approved by accident. Every service has `/health`
for liveness and `/ready`, which checks its dependencies; a blackbox prober hits them
every 15 seconds."

**Dashboards.** "There are five dashboards, one per audience, as section 7.6 asks. The
first row of each answers 'is it healthy?', with green, amber and red thresholds on the
key numbers. Platform
Health is for whoever is on call: services up, failure rate, restarts, the SLOs and the
VM. Agent Performance shows where scan time goes. LLM Usage and Cost shows tokens and
money per scan against the budget. PR Gate and Quality shows decisions, block rate and
time to decision, and the quality trend: new versus fixed findings and false-positive
feedback. Errors and Logs is for debugging: errors by code, failed scans with a link to
their trace, and log search by scan id. On top of these I imported the two community
dashboards the trainer showed us, Node Exporter Full for the VM and cAdvisor for each
container."

**Alerts, SLOs, runbook.** "Prometheus evaluates 14 alert rules: the 11 from section 7.7
plus LLM errors, a scrape target going down and the VM disk filling. Each has a severity
and links to its runbook section. Alertmanager sends them to the orchestrator, where they
show on the Alerts page, and can also e-mail or post to Teams. The SLOs from section 7.8
are recording rules, shown as tiles at the top of Platform Health. The runbook has one
section per alert: what it means, how to confirm, how to mitigate and who to call."

**Drill (before the live injection).** "We ran the brief's four fault-injection scenarios
and timed them. Stopping an MCP server was detected in about two and a half minutes,
forged webhooks in 20 seconds, scan timeouts in 90 seconds, all inside the five-minute
SLO. Let me do the first one live now." *(Then follow demo part 7.)*

**What monitoring revealed (close).** "Monitoring found real problems. A Grafana metrics
endpoint was silently refusing Prometheus on the VM; the 'target down' view exposed it.
The MCP library logged a harmless error on every session close, which flooded the error
panel and hid real errors; we filtered exactly that message. And the token and cost
panels showed that retrieval roughly doubles tokens per scan, which fed the RAG top-k
decision."

---

## Part C: likely questions

| Question | Answer |
|---|---|
| Why not Azure Monitor / Application Insights? | The trainer's instruction for v1.1. Each requirement maps to an equivalent (see the opening). The Azure budget alert is still in Azure. |
| Where is the application map? | Tempo's service graph, built from the same spans; also a panel on dashboard 1. |
| How do you avoid high-cardinality metrics? | Labels come from small fixed sets (values from outside, such as webhook event names, collapse to `other`); scan ids, paths and users go only in traces and logs. |
| Do logs or traces contain code, prompts or secrets? | No. Secrets are masked by pattern before logging; spans record deployment, tokens and status, not prompt text; findings are logged by file and line. |
| Sampling? | 100% in the project; about 10% in production through `OTEL_TRACES_SAMPLE_RATIO`. |
| Retention and cost? | 30 days in Loki, Prometheus and Tempo, on the VM's disk; no per-GB ingestion cost. The VM is about $60 a month while running and is deallocated when idle. |
| Availability from two locations? | The prober runs on the VM (one location). An external uptime check on the public `/health` would add the second. |
| How fast is an incident detected? | 20 s to about 2.5 min in the drill, inside the 5-minute SLO. |
| What happens to a PR when a service is down? | The gate fails closed: the PR is blocked with a fail-closed status, the GateFailClosedSpike alert counts these, and the runbook says to re-run the check after recovery. |
