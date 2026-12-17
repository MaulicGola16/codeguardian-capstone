# Monitoring demo: Docker Hub, Prometheus, Grafana, Loki, Tempo (about 12 minutes)

A step-by-step run sheet for the observability and monitoring part of the demo (20 of
the 100 marks). It fits inside the 25-minute demo as parts 5-7 of `docs/demo-script.md`,
or can be shown on its own. What to *say* for each step is in
`docs/monitoring-walkthrough.md` (Part B).

| What | Where |
|---|---|
| UI (scans, Alerts page) | https://codeguard-maulic.westus.cloudapp.azure.com/ui/ |
| Kibana (ELK logs) | https://codeguard-maulic.westus.cloudapp.azure.com/kibana/ (no login; open only from your IP) |
| Grafana | https://codeguard-maulic.westus.cloudapp.azure.com/grafana/ (`admin`, or read-only `reviewer`; passwords `GRAFANA_ADMIN_PASSWORD` / `GRAFANA_VIEWER_PASSWORD` in `.env`) |
| Prometheus | SSH tunnel (step 0.4), then http://localhost:9090 |
| Docker Hub | https://hub.docker.com/u/maulic16 |
| Scanned repositories | **Seeded demo repo** (`evaluation/seeded_repo`, a small shop app with planted defects; the UI's *Seeded demo repo* button) and **`MaulicGola16/codeguardian-pr-demo`** on GitHub (for real PRs) |

The UI and Grafana open only from your own IP; the webhook and `/health` are public.

---

## 0. Preparation (the day before)

**0.1 Azure services are up.** `https://codeguard-maulic.westus.cloudapp.azure.com/ready`
must show `"status":"ready"`. If it shows `cosmos_db: fail` (the shared resource group
has been cleaned up twice), run `docs/cloudshell-create-ai.sh` in Cloud Shell, then on the
PC refresh the keys in `.env`, rebuild the knowledge index (`python -m rag.ingest`), copy
`.env` to the VM and run `bash infra/vm/start.sh` there.

**0.2 GitHub webhook.** `MaulicGola16/codeguardian-pr-demo` → Settings → Webhooks →
Payload URL `https://codeguard-maulic.westus.cloudapp.azure.com/webhooks/github`, content
type `application/json`, secret = `WEBHOOK_SECRET` from `.env`, event *Pull requests*.
*Recent deliveries* must show 200.

**0.3 Community dashboards.** Grafana (as `admin`) → Dashboards → New → Import → **1860**
→ Load → data source *Prometheus* → Import. Same for **14282**.

**0.4 Prometheus tunnel** (Prometheus is not public on the VM). Keep this PowerShell
window open during the demo:
```powershell
ssh -N -L 9090:localhost:9090 azureuser@codeguard-maulic.westus.cloudapp.azure.com
```

**0.5 Put live data on the dashboards: 10 scans and 3 PRs** (the brief's minimum). Use
these exactly, so every dashboard has something to show:

| # | Where | What to enter | Shows up on |
|---|---|---|---|
| 1 | UI → New scan → *Full repository* → **Seeded demo repo** | Repository id `demo-seeded` | all dashboards; security event (shop/db.py has a prompt-injection comment) |
| 2 | same | Repository id `team-a` | per-repository views |
| 3 | same | Repository id `team-b` | |
| 4 | Scan 1's page → a `ruff-…` finding → **Mark false positive** (reason: "accepted pattern") → **Re-scan now** | | PR Gate: false-positive rate, new/existing/fixed |
| 5 | UI → New scan → *Selected files (PR mode)* → Seeded demo repo | Repository id `demo-seeded`, files `shop/db.py` | PR Gate: block decision |
| 6 | same | files `shop/reports.py` | PR Gate: decisions |
| 7 | UI → New scan → *Full repository* → **Demo PR repo** | Repository id `pr-demo` | a public GitHub repository scanned |
| 8 | GitHub `codeguardian-pr-demo`: branch `demo-blocked` (adds the SQL-injection `search_products` from `docs/demo-script.md`) → open PR to `main` | | real PR blocked; time to decision |
| 9 | Branch `demo-approved` (README edit) → open PR | | real PR approved |
| 10 | Push any small commit to the open PR #3 (`feature/backup-export`) | | PR re-scan (synchronize event) |
| 11 | Drill scenario 3 (PowerShell, from the project folder): `python scripts/incident_drill.py --scenario 3 --ssh azureuser@codeguard-maulic.westus.cloudapp.azure.com --orchestrator https://codeguard-maulic.westus.cloudapp.azure.com` | | Errors dashboard: webhook bad signatures; an alert fires and resolves |

Then wait 5 minutes and check that no panel on the five dashboards says *No data*.

**0.6 Screenshots for the submission** (take them now, with this data): the five
dashboards, 1860, 14282, a trace and the service graph, logs of one scan, Prometheus
Targets and Alerts, the UI Alerts page, the Docker Hub repository list.

## 1. On the day (15 minutes before)

1. Start the VM if it is deallocated (Cloud Shell `az vm start -g Azure -n maulicVM`);
   check `/ready`.
2. Open the Prometheus tunnel (0.4).
3. Open tabs: Docker Hub (maulic16), UI, Grafana dashboard 1, Prometheus Targets,
   `monitoring/runbook.md` (*Service down*), `evaluation/results/drill/drill-report.md`.
4. Open an SSH window to the VM: `ssh azureuser@codeguard-maulic.westus.cloudapp.azure.com`,
   then `cd codeguardian-capstone`.
5. Run one warm-up scan (seeded repo) so the live scan is fast.

---

## 2. The demo, step by step

### Step 1: Containers and Docker Hub (1.5 min)

1. **Docker Hub** tab: the nine public repositories `maulic16/codeguardian-*`
   (orchestrator, five agents, three MCP servers), each tagged `latest` and with the git
   commit it was built from.
2. **SSH window**:
   ```bash
   docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Status}}"
   ```
   Point at: 19 containers; the nine app containers run the Docker Hub images; the ten
   monitoring containers run the official images (`prom/prometheus`, `grafana/grafana`,
   `grafana/loki`, `grafana/tempo`, `prom/alertmanager`, node-exporter, cAdvisor, blackbox
   exporter, Caddy). All have `restart: unless-stopped`, so they come back after a crash or
   a VM reboot.
3. One sentence on deployment: "New code is built and pushed to Docker Hub from the dev
   PC; on the VM, `start.sh` pulls the images and restarts what changed."

### Step 2: Prometheus (1 min)

1. http://localhost:9090 → **Status → Targets**: 27 targets **up**, in groups:
   `codeguardian` (the nine services' metrics), `availability` and `readiness` (blackbox
   probes of `/health` and `/ready`), `node` (the VM), `cadvisor` (containers) and
   `monitoring` (Prometheus, Alertmanager, Loki, Tempo, Grafana, blackbox themselves).
2. **Alerts**: the 14 rules loaded, grouped, with severities.
3. Type `cg_scans_total` in the query box → **Execute**: the custom metric, with its
   `mode` and `status` labels.

### Step 3: A live scan, followed through traces and logs (3 min)

1. **UI** → New scan → *Full repository* → **Seeded demo repo**, repository id
   `monitoring-demo` → **Start scan**. Copy the scan id (`scan-…`) when it finishes
   (about a minute).
2. **Grafana → Explore → Tempo** → TraceQL:
   `{ span.cg.scan_id = "<scan id>" }` → open the trace. Point at: one trace across the
   orchestrator, scanner, validator, report and report-validator agents and the MCP
   servers; parallel `scan_files` branches; `llm.call` spans with tokens and latency (no
   prompt text); `tool.call` / `mcp.tool` spans; `rag.retrieve`.
3. Same screen → **Service graph** tab: the application map (who calls whom, rate,
   errors).
4. From a span → **Logs for this span** (Loki): the JSON log lines of that step, with
   `trace_id` and `scan_id`.
5. **Dashboard 5, Errors and Logs** → paste the scan id in the *scan id* box at the top →
   *Logs for this scan id (all services)*: every line of this scan from every container.
   Scroll to *Security events*: the prompt-injection comment in `shop/db.py`, logged with
   file and line numbers only.

### Step 3b: Logs in the ELK stack (2 min)

The trainer asked for logs in **ELK** (Elasticsearch, Logstash, Kibana) with an agent that
collects them; all of it runs in containers (`docker-compose.elk.yml`).

1. Say the flow: "**Filebeat** is the agent: it reads every container's log file on the
   VM. **Logstash** parses each JSON line into fields: service, level, scan id, trace id,
   error code. **Elasticsearch** stores them in daily indices kept 30 days. **Kibana** is
   where we search them."
2. Open **Kibana**: https://codeguard-maulic.westus.cloudapp.azure.com/kibana/ → Dashboards
   → **CodeGuardian logs (ELK)**: log lines, ERROR lines, scans seen, security events,
   log volume by service, levels, errors by code and service, the errors list and the
   security events list.
3. **Discover** → data view *CodeGuardian logs* → search
   `app.scan_id : "<scan id from step 3>"`: every log line of that scan from every
   container, in order.
4. **From logs to the trace**: open one line, click its `app.trace_id` (*open trace*): the
   same request opens as a trace in Grafana/Tempo. "Logs tell us *what* went wrong; the
   trace shows *where* in the chain of services it happened."
5. Root cause in one query: `app.level : ERROR` → pick the error → its `app.error_code`,
   `app.service` and trace.

### Step 4: The five dashboards (4 min)

Use the **Service** filter at the top of each to show it works (pick `scanner-agent`, then
back to *All*).

| Dashboard | Point at (top row first) |
|---|---|
| **1. Platform Health** | Services up 9/9, availability probes, failure rate, restarts; the five **SLO** tiles; CPU and memory per container; status codes; *Service graph*; VM CPU, memory, disk |
| **2. Agent Performance** | Scan success rate, p95 scan duration; scans per hour by mode and status; slowest steps; tool-call success rate; retries; validator rejection rate |
| **3. LLM Usage and Cost** | Tokens and estimated cost per scan; monthly cost vs the 20 USD budget; tokens by agent; model latency p50/p95; 429/timeout rate; RAG latency and empty-result rate |
| **4. PR Gate and Quality** | PRs scanned, block rate, time to decision; approve/block decisions (the PRs from 0.5); findings by severity and category; new/existing/fixed; false-positive feedback rate; top vulnerable files |
| **5. Errors and Logs** | Errors by code and service; failed scans with trace links; recent ERROR logs; webhook bad signatures (scan 11); alerts received |

Then the two community dashboards: **1860 Node Exporter Full** (the VM) and **14282
cAdvisor** (each container).

**Read-only access**: open a private browser window, sign in to Grafana as `reviewer`: the
dashboards load, but there is no *Edit* or *Save*.

**The brief's test question**: "What failed in the last hour, why, and for which
repository?": dashboard 5 → *Failed or timed-out scans* → *Failed scans (with trace
links)* → open the trace → its logs show the error code and the repository.

### Step 5: Live fault injection (3 min)

1. **SSH window**:
   ```bash
   docker compose stop analysis-mcp
   ```
2. **UI** → start a scan of the seeded repo (repository id `monitoring-demo`). It fails
   with a `TOOL_*` error code.
3. While waiting (about 2.5 minutes): **dashboard 1** *Availability probes* turns red for
   analysis-mcp; **dashboard 5** shows the error by code and the failed scan.
4. **ServiceDown** fires: show it on the UI's **Alerts** page (sent by Alertmanager) and in
   Prometheus → Alerts (red, *firing*).
5. Open `monitoring/runbook.md` → *Service down* and follow it: confirm (dashboard 1, the
   container is stopped), then mitigate:
   ```bash
   docker compose start analysis-mcp
   ```
   Re-run the scan: it completes. After a minute or two the alert shows as resolved.
6. Show `evaluation/results/drill/drill-report.md` and the post-incident review: the
   brief's four scenarios with detection and recovery times, all inside the 5-minute SLO.

### Close (30 s)

"Metrics tell us something is wrong, traces show where, logs explain why, all joined by
the scan id and trace id. Everything runs in containers from Docker Hub on one Azure VM,
keeps 30 days of data, and never records secrets, prompts or source code."

---

## If something goes wrong

| Problem | Fallback |
|---|---|
| A live scan is slow | Use the scan ids from 0.5; their traces and logs are already there |
| Tempo shows no trace for a fresh scan | Wait 30 s (traces are flushed in batches), or use a scan from 0.5 |
| An alert takes long to fire | It needs the `for` window (2 min for ServiceDown); talk through the runbook meanwhile, or show the drill report |
| `/ready` not ready | Section 0.1 (Azure services removed); show the screenshots from 0.6 |
| You cannot open the UI or Grafana | Your IP changed: update the NSG rule and `MY_IP` (see `docs/demo-script.md`, "30 minutes before") |
