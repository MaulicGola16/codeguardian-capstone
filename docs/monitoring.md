# CodeGuardian AI: monitoring and observability (v1.1)

The project document v1.1 adds Phases 13-17: telemetry, structured logs, error tracking,
five dashboards, alerts, SLOs, a runbook and an incident drill. As the trainer asked,
everything runs **in containers with Prometheus and Grafana** (no Azure Monitor), next to
the application on **one Azure Ubuntu VM with Docker**, continuously.

## How it fits together

```
 9 app services ──/metrics :9464──▶ Prometheus ──rules──▶ Alertmanager ──▶ orchestrator (UI "Alerts")
   │  (OpenTelemetry)                  ▲    ▲                        └──▶ e-mail / Teams (optional)
   ├──traces (OTLP)──▶ Tempo ──service graph──┘    │
   └──JSON logs (stdout)──▶ Promtail ──▶ Loki      │
 node-exporter (VM) · cAdvisor (containers) · blackbox (/health probes) ──┘
                 Grafana: 5 CodeGuardian dashboards + community dashboards
```

| Signal | What | Where it is built |
|---|---|---|
| Metrics | The section 7.3 catalogue: `cg.scans.total`, `cg.scan.duration_ms`, `cg.step.duration_ms`, `cg.findings.total`, `cg.validator.rejected`, `cg.report.validation`, `cg.pr.decisions`, `cg.pr.time_to_decision_ms`, `cg.llm.tokens`, `cg.llm.latency_ms`, `cg.llm.errors`, `cg.tool.calls`, `cg.retries.total`, `cg.rag.latency_ms`/`cg.rag.empty`, `cg.webhook.events`, `cg.feedback.total`, plus `cg.errors.total`, `cg.llm.cost_usd`, `cg.scan.tokens` | `common/telemetry.py` |
| Traces | One trace per scan or PR (`scan.run` / `pr.run` / `webhook.github`), `workflow.node.*`, `agent.*`, `gate.decide`, `tool.call`, `mcp.tool`, `llm.call`, `rag.retrieve`; W3C `traceparent` on every A2A, MCP, OpenAI and GitHub call | `common/telemetry.py`, `services/orchestrator/graph.py`, `services/agents/server.py`, `services/scanner_agent/llm.py` |
| Logs | One JSON object per line: `ts`, `level`, `service`, `event`, `trace_id`, `scan_id`, `agent`, `step`, `tool`, `duration_ms`, `tokens_in/out`, `error_code`; secrets masked; never code or prompts | `common/logging.py` |
| Errors | Taxonomy codes (section 7.9) on logs, spans, metrics and run records | `common/errors.py`, `monitoring/error_catalogue.md` |
| Health | `/health` (alive) and `/ready` (dependencies answer) on every service; blackbox probes every 15 s | `common/readiness.py` |
| Dashboards | 1 Platform Health · 2 Agent Performance · 3 LLM Usage and Cost · 4 PR Gate and Quality · 5 Errors and Logs | `monitoring/grafana/build_dashboards.py` |
| Alerts and SLOs | 14 rules (the 11 of section 7.7 + LLM errors, metrics target down, VM disk), 5 SLO recording rules | `monitoring/prometheus/rules/codeguardian.yml` |
| Runbook, queries | Per-alert runbook; PromQL/LogQL/TraceQL query pack | `monitoring/runbook.md`, `monitoring/queries/query-pack.md` |
| Drill | The four fault-injection scenarios, timed | `scripts/incident_drill.py` |

## Run it locally (Docker Desktop)

```powershell
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d --build
```

| What | Where |
|---|---|
| Demo UI | http://localhost:8000 (API token from `.env`) |
| Grafana | http://localhost:3000 (user `admin`, password `GRAFANA_ADMIN_PASSWORD` in `.env`) |
| Prometheus | http://localhost:9090 (Status → Targets, Alerts) |
| Alertmanager | http://localhost:9093 |

`.env` needs `GRAFANA_ADMIN_PASSWORD` and `ALERT_WEBHOOK_TOKEN` (any random strings).
Optional alert destinations: `ALERT_EMAIL_TO` + `ALERT_SMTP_*`, or `TEAMS_WEBHOOK_URL`
(a Teams channel → Connectors/Workflows → incoming webhook). Without them, alerts still
reach the orchestrator and show in the UI's **Alerts** page and in Grafana.

Regenerate the dashboards after editing the generator:
`python monitoring/grafana/build_dashboards.py` (Grafana reloads them within a minute).

## Community dashboards (as the trainer showed)

Import ready-made dashboards from grafana.com: Grafana → **Dashboards → New → Import**,
type the ID, **Load**, pick the **Prometheus** data source, **Import**.

| ID | Dashboard | Shows |
|---|---|---|
| **1860** | Node Exporter Full | The VM: CPU, memory, disk, network, load |
| **14282** | Cadvisor exporter | Every container: CPU, memory, network, restarts |
| **13639** | Logs / App (Loki) | Log volume and search (pick the **Loki** data source) |

(Imported dashboards live in Grafana's database volume; they survive restarts. To keep
them in git, save their JSON to `monitoring/grafana/dashboards/community/`.)

## Deploy on the Azure VM

1. **On your PC** (PowerShell): create an SSH key if you have none, and find your public IP.
   ```powershell
   ssh-keygen -t ed25519            # press Enter for the defaults
   type $HOME\.ssh\id_ed25519.pub   # copy this line
   curl.exe https://ifconfig.me     # your public IP
   ```
2. **In Azure Cloud Shell (Bash)**: create the VM.
   ```bash
   git clone https://github.com/MaulicGola16/codeguardian-capstone.git && cd codeguardian-capstone
   SSH_PUBLIC_KEY="<the line from step 1>" MY_IP=<your ip> RG=Azure SUFFIX=maulic bash infra/vm/deploy_vm.sh
   ```
   It prints the VM's DNS name and the next two commands.
3. **On your PC**, from the project folder (2-3 minutes after step 2):
   ```powershell
   scp .env azureuser@<vm dns name>:codeguardian-capstone/.env
   ssh azureuser@<vm dns name> "cd codeguardian-capstone && CADDY_DOMAIN=<vm dns name> MY_IP=<your ip> bash infra/vm/start.sh"
   ```
4. **GitHub**: in `codeguardian-pr-demo` → Settings → Webhooks, set the payload URL to
   `https://<vm dns name>/webhooks/github` (same secret as before).

Open `https://<vm dns name>` (UI) and `https://<vm dns name>/grafana/` (Grafana). Both answer
only your IP; the webhook and `/health` are public. Prometheus and Alertmanager: SSH tunnel,
`ssh -L 9090:localhost:9090 -L 9093:localhost:9093 azureuser@<vm dns name>`.

**Update** after pushing new code: `ssh azureuser@<vm> "cd codeguardian-capstone && bash infra/vm/start.sh"`.
**Stop paying for compute** when idle: Cloud Shell `az vm deallocate -g Azure -n maulicVM` (the VM was created in the portal as `maulicVM`; `deploy_vm.sh` would name it `vm-codeguard-maulic`);
start again with `az vm start ...`: Docker and every container come back on their own.

## Incident drill

```powershell
python scripts/incident_drill.py --scenario all       # local stack; or --orchestrator https://<vm>
```

Each scenario injects the fault, drives traffic, waits for the alert, recovers and times it;
the report is written to `evaluation/results/drill/drill-report.md`. Take screenshots of the
alert (UI → Alerts), the Grafana panel and the affected scan's trace.

| # | Fault | Expected alert |
|---|---|---|
| 1 | Stop `analysis-mcp` | ServiceDown |
| 2 | Wrong Azure OpenAI deployment name in the scanner | LLMErrors |
| 3 | 10 webhooks with a wrong signature | WebhookBadSignatures |
| 4 | Scan time budget 15 s, PR-mode scans | ScansFailing, GateFailClosedSpike |

## Differences from the document (and why)

- **Prometheus + Grafana + Loki + Tempo instead of Application Insights / Log Analytics /
  Workbooks**: the trainer's instruction. Each document requirement maps to an equivalent:
  Workbooks → Grafana dashboards; KQL query pack → PromQL/LogQL/TraceQL query pack;
  Application map → Tempo service graph; availability test → blackbox probes;
  action group → Alertmanager receivers.
- **Availability from two locations**: the blackbox prober runs on the VM itself (one
  location). An external probe (for example a free uptime monitor hitting `/health`) would
  add the second.
- **Azure budget alert** (cost of the VM and other Azure resources) stays in Azure
  (`infra/observability.sh` created it); the LLM cost alert is in Prometheus.
