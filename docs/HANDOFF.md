# CodeGuardian AI: handoff for the next session (2026-12-14)

Paste or point the next chat at this file. Project folder:
`C:\Users\Administrator\Desktop\CodeGuardian Capstone`; GitHub:
https://github.com/MaulicGola16/codeguardian-capstone (branch `main`).

## Ground rules (from the user)

- Commit and push only when asked; one commit per phase; **the user is the only author:
  never add a Co-Authored-By line or any Claude attribution**.
- Never put keys in chat output, commits or memory; `.env` is git-ignored. Before each
  commit: check no secrets in the diff and run Gitleaks
  (`docker run zricethezav/gitleaks:v8.21.2 protect --staged ...`).
- Shared resource group `Azure` (other trainees too): never assume a resource is ours.
  The account `user-26@...onmicrosoft.com` has only **Contributor**: no role
  assignments, no data-plane roles. Local `az` CLI cannot do *write* operations
  (Conditional Access MFA claims); use **Azure Cloud Shell** (PowerShell mode: set
  `$env:VAR="..."` instead of `VAR=... cmd`).
- Ask before posting anything to GitHub PRs (the user declined one live posting).

## Status by phase

| Phase | State | Commit |
|---|---|---|
| 2-10 | done | ... `732e231` |
| 11 | 11B done (MAF workflows + PR gate, `docs/maf-vs-langgraph.md`); **11A Foundry live run blocked**: needs trainer to grant **Azure AI User** on `Foundry-LLMD` to user-26 (then `python -m services.foundry check/create/test`, set `REPORT_VALIDATOR_BACKEND=foundry`) | `46b3c27` |
| 12 | done: deployed to Azure Container Apps via `infra/deploy.sh` (run in Cloud Shell); orchestrator `https://orchestrator.purplemoss-859806e3.eastus.azurecontainerapps.io`; webhook on demo repo; PR #3 blocked end to end; logs in `law-codeguard-maulic` | `b31eee6`, `3f60a48`, `6dc8ab0` |
| 13 | done (Azure steps pending, see below) | `b1785bf` |
| 14 | done (demo itself pending) | `0821197` |

Azure costs ~$1-2/day while deployed; remove with `RG=Azure SUFFIX=maulic bash
infra/destroy.sh` in Cloud Shell when finished. Demo repo PR #3 is paused at
human review (override possible as `MaulicGola16`).

## Phase 13 (Observability, security hardening, evaluation): committed b1785bf

All Phase 13 work is in the working tree (328 tests pass, Ruff check and format clean,
Gitleaks clean on changed files). Results: `evaluation/results/phase13/evaluation-sheet.md`.

- Token budget, OpenTelemetry metrics, prompt versions / `RAG_TOP_K` (previous session).
- Experiments run (`experiments.md`): all configs 9/9 vulnerabilities; F1 0.84-0.90
  within run-to-run spread; no-RAG uses about half the tokens. Default left at v2/top-4.
- 10-PR test set: run 1 (gate scope all) 9/10 correct approve/block, pr10 clean feature
  blocked over a pre-existing finding. User chose **diff-aware gating** (2026-12-15):
  `services/pr_gate_agent/scope.py`, `GATE_SCOPE=changed` default, Pre-existing section on
  the PR, 17 tests in `tests/test_pr_scope.py`. Run 2: 10/10 correct approve/block, 8/10
  exact, injection PRs 2/2; replaying run 1's findings through the new policy flips only
  pr10. Trade-off documented in `docs/security-review.md` §6 item 8.
- Security review `docs/security-review.md`; `mcp` upgraded 1.29.0 -> 1.30.0 (5 CVEs);
  Semgrep (pins mcp 1.29.0) now runs from its own venv in analysis-mcp
  (`requirements-semgrep.txt`); the accepted residual risk is documented.
- Azure: `infra/observability.sh` (App Insights, Key Vault secret, workbook from
  `infra/workbook.json`, budget filtered to our resources, needs `BUDGET_EMAIL`),
  `deploy.sh` wires the connection string when the secret exists, `destroy.sh` removes
  them. **Not run yet**: after the Phase 13 commit is pushed, in Cloud Shell `git pull`,
  run observability.sh, then deploy.sh (new image tag).

Next: Cloud Shell
steps, then Phase 14 (demo and walkthrough).

## Phase 14 (demo, documentation, handover): committed 0821197

- HTML/PDF report: `common/report_html.py` (report spec section 7), `GET
  /scans/{id}/report.html`, `scripts/render_report.py` (PDF via headless Edge/Chrome);
  the stored report now also carries scope, validation record and config
  (`report_context` in `graph.py`).
- Samples: `scripts/phase14_sample_report.py` -> `evaluation/results/phase14/` (18-19/24,
  0 FP, 9/9 vulns; regenerated with knowledge citations).
- `docs/design-note.md`, `docs/demo-script.md`, `scripts/demo.py` (rehearsed locally on
  Compose: full scan 83 s over A2A, suppress + re-scan, trace). Rehearsal left a
  `demo-rehearsal` repo key with one feedback entry in Cosmos DB.
- README: mermaid architecture diagram, configuration reference, Phase 14 section.
- 351 tests pass; Ruff and Gitleaks clean.

Next: redeploy so Azure serves report.html; the user
prepares the demo branches/PRs on the demo repo and records screenshots (submission
checklist 11.1), then the demo; afterwards scale down / destroy.sh.

## After Phase 14: committed a746704 (2026-12-15)

Audit fixes: knowledge citations on validated findings (validator `with_sources`), LLM
deny-list (`common/denylist.py`, `LLM_DENY_PATTERNS`), MCP tool-call metrics
(`server_base`, `codeguardian.mcp.*`; App Insights secret now on all 9 apps), CI workflow
(`.github/workflows/ci.yml`; replayed in clean Python 3.12: install ok, 374 passed; full
history Gitleaks clean after allowlisting two masking-test files), Semgrep removed from
requirements-dev (pipx), README Phase 1 row. Sample report regenerated (12/18 findings
cite knowledge sources = all with a CWE). Illustrated guide:
`docs/guide/CodeGuardian_Demo_Guide.{html,pdf}` + `docs/guide/img/` (real screenshots;
Azure portal views are "capture yourself" boxes).

## Demo UI (2026-12-15, committed)

`services/orchestrator/ui/` (index.html, app.css, app.js; light theme, no build, strict
CSP) served at `/ui` by the orchestrator. New API: `GET /scans`, `GET /info`,
`POST /scans/{id}/feedback`, `GET /memory/feedback`; `Orchestrator.recent()` lists scans
from the checkpointer; PR review "Full report" link now opens `/ui/#/scan/<id>`.
Verified on a local test server (no token, in-process agents, real Cosmos under repo id
`ui-test-seeded`): live pipeline, trace, embedded report, mark false positive + re-scan
-> suppressed. Note: with in-memory memory the orchestrator and validator use separate
stores, so suppression only shows with Cosmos (as on Compose/Azure). Guide has a
"Present from the demo UI" part (28 pages). 377 tests pass.


## v1.1 monitoring (2026-12-16, uncommitted)

Project document v1.1 (`CodeGuardian_AI_Capstone_Project_Document_v1.1.docx`, local, not in
git) adds Phases 13-19 (monitoring = 20 marks). Trainer: no Azure Monitor; Prometheus +
Grafana in containers on an Azure Ubuntu VM with Docker, continuously; pick community
dashboards. Built: `common/telemetry.py` (cg.* catalogue, Prometheus :9464, OTLP traces to
Tempo, httpx traceparent), `common/errors.py` (taxonomy), `common/readiness.py` (/ready),
logs with service/event/trace_id, LLM callback (`services/scanner_agent/llm.py`),
`docker-compose.monitoring.yml` (Prometheus, Alertmanager, Grafana, Loki, Promtail, Tempo,
node-exporter, cAdvisor, blackbox), `monitoring/` (rules, dashboards generator, runbook,
error catalogue, query pack), `scripts/incident_drill.py`, `infra/vm/` (deploy_vm.sh,
cloud-init, Caddyfile, start.sh) + `docker-compose.vm.yml`, UI Alerts page, `docs/monitoring.md`.
Verified locally: 18 containers up, all Prometheus targets up, 71 PromQL + 6 LogQL panel
queries valid, 19 rules healthy, one trace per scan across 7 services (~350 spans).

**Azure (2026-12-16 ~12:00):** Cosmos DB, AI Search, Key Vault, ACR and Container Apps names
no longer resolve in public DNS (likely deleted in a clean-up of the shared RG); Foundry still
resolves but the API key in .env returns 401. User must confirm in Cloud Shell (infra/check.sh)
and get a new Foundry key; Cosmos/Search must be recreated before full scans work again
(RAG index re-ingest: rag/ingest.py). Local testing used COSMOS_ENDPOINT= SEARCH_ENDPOINT=
RAG_TOP_K=0 overrides.

## STATE AT END OF CHAT (2026-12-16 ~13:00) — start here

Committed and pushed: `f685436` (v1.1 monitoring + VM scripts). CI for it PASSED (all 3 jobs)
(https://github.com/MaulicGola16/codeguardian-capstone/actions).
Local-only, uncommitted: `docs/HANDOFF.md`, `docs/demo-narration.{md,pdf}` (user said "not now").

Azure after the clean-up (user ran infra/check.sh): everything MISSING except the budget.
User recreated resources and updated `.env`, but verification FAILED:
- AOAI_ENDPOINT=https://foundry-llme.openai.azure.com/openai/v1 (new Foundry, resolves) →
  key returns 401: user must re-copy KEY 1 from foundry-llme → Keys and Endpoint.
- SEARCH_ENDPOINT=https://srch-codeguard-maulic... and COSMOS_ENDPOINT=https://cosmos-maulic...
  do NOT resolve: recreated under other names or still provisioning. Asked user to run:
  az resource list -g Azure --query "[?type=='Microsoft.DocumentDb/databaseAccounts' || type=='Microsoft.Search/searchServices' || type=='Microsoft.CognitiveServices/accounts'].{name:name, type:type, state:properties.provisioningState}" -o table
  then fix COSMOS_ENDPOINT / SEARCH_ENDPOINT in .env.
- Then: verify with common/readiness.py checks + a chat and embedding call; rebuild the RAG
  index in the new AI Search (rag/ingest.py; 106 chunks expected); Cosmos containers are
  created on first use.

VM (user's next step, after pull): in Cloud Shell, one line:
  cd ~/codeguardian-capstone && git pull && SSH_PUBLIC_KEY="<user's ed25519 pub key>" MY_IP=<your public IP> RG=Azure SUFFIX=maulic bash infra/vm/deploy_vm.sh
It prints the VM DNS name plus scp/ssh commands; run those only after .env verifies.
Then: GitHub webhook → https://<vm>/webhooks/github; import Grafana 1860 + 14282 on the VM;
10 scans + 3 PRs; drill (scenario 2 still pending a working key); screenshots of 5 dashboards,
alerts, a trace, drill report. Budget alert still mails you@example.com.

Local stack currently runs with overrides COSMOS_ENDPOINT= SEARCH_ENDPOINT= RAG_TOP_K=0
(restart normally with `docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d`
once .env works). Grafana http://localhost:3000 (admin / GRAFANA_ADMIN_PASSWORD in .env).
Drill results: evaluation/results/drill/drill-report.md (1: 147 s, 3: 20 s, 4: 90 s).
User's step list (11 steps) was given in chat; they have done steps 1-5, skipped 6.

## Azure recreated (2026-12-16 ~13:15 UTC)

`.env` now verifies: Cosmos `cosmos-maulic` (westus2, key refreshed), AI Search
`srch-codeguard-maulic` (free tier, eastus), Foundry `foundry-maulic` (AIServices S0, eastus;
`AOAI_ENDPOINT=https://foundry-maulic.openai.azure.com/openai/v1`) with deployments
`gpt-4.1-mini` (GlobalStandard 100) and `text-embedding-3-small` (**DataZoneStandard 20**:
GlobalStandard and Standard quota in eastus are full across the shared subscription).
RAG index `security-knowledge` rebuilt: 106 chunks. `foundry-llme` was never visible to this
account. Local `az login` works for reads and listKeys; writes still fail on MFA, so they
go through Cloud Shell (it opens in **Bash** mode; script `docs/cloudshell-create-ai.sh`).
Local stack restarted without overrides: /ready all ok; full scan 72 s, 20 findings, knowledge
citations present. Added `McpSessionCloseFilter` (common/logging.py + test) to drop the MCP
SDK's benign "Error in standalone SSE writer" (ClosedResourceError after DELETE /mcp), which
flooded Grafana's Recent ERROR logs; re-scan: 74 session closes, 0 ERROR lines. Uncommitted.
Next: the VM deploy step above.

## VM live (2026-12-16 ~14:00 UTC)

`deploy_vm.sh` failed (Standard_B2ms SkuNotAvailable in eastus; it left an unused
`nsg-codeguard-maulic` in eastus). User created the VM in the portal instead: `maulicVM`,
westus, Standard_D2alds_v7 (2 vCPU, ~4 GB RAM + 4 GB swap; stack uses ~2 GB), IP
23.100.40.75, NSG `maulicVM-nsg` (SSH from the user's IP, 80/443 public), DNS
`codeguard-maulic.westus.cloudapp.azure.com`, cloud-init from infra/vm/cloud-init.yaml.
`.env` copied, `infra/vm/start.sh` run: 19 containers, Let's Encrypt cert, /ready all ok,
first scan 52 s / 20 findings. Fix: Grafana /metrics returned 403 to Prometheus because
of sub-path serving; Caddy now strips /grafana (`handle_path`) and start.sh sets
GRAFANA_SUB_PATH=false -> 27/27 targets up. Next: GitHub webhook to
https://codeguard-maulic.westus.cloudapp.azure.com/webhooks/github, import Grafana 1860 +
14282, 10 scans + 3 PRs, drill (scenario 2 now possible), screenshots.
Docker Hub (2026-12-16): the 9 app images are public as `maulic16/codeguardian-<service>`
(tags `latest` and `4f80ed8`; scanned: no .env, keys or secret values inside). Compose has
`image: ${CG_IMAGE_REPO:-maulic16}/codeguardian-<svc>:${CG_IMAGE_TAG:-latest}`; start.sh
now pulls (`BUILD=1` builds instead). Publish new code: `docker compose build && docker
compose push` on the dev PC (Docker Desktop signed in as maulic16), then start.sh on the
VM. Verified on the VM: 9 containers on Hub images, 27/27 targets, scan 41 s.
Prompt-injection security event (v1.1 Phase 18 requirement, uncommitted at time of
writing): `common/injection.py` detects text addressing the reviewing model; the scanner
logs WARNING "security event: possible prompt injection in scanned code" (event_type
security; file, kinds, line numbers only), counts `cg.security.events`, stores it in the
scan status (`security_events`); dashboard 5 panel, query pack #13, `tests/test_injection.py`.
Verified locally on the seeded repo (shop/db.py lines 23-25). Not yet on Docker Hub/VM.
`docs/demo-script.md` rewritten as the 25-minute v1.1 run sheet for the VM.

## Second clean-up (2026-12-17)

Overnight Cosmos DB, AI Search and foundry-maulic were deleted again (nothing in this
account's activity log; done with wider rights). The user recreated them: `cosmos-maulic`
(serverless, westus2), `srch-codeguard-maulic` (free), and Foundry **`Foundry-M`** (eastus,
endpoint https://foundry-m.openai.azure.com/openai/v1) with `gpt-4.1-mini` and
**`text-embedding-3-large`** (EMBED_DEPLOYMENT). Embeddings now request
`dimensions=1536` (rag/azure_clients.py), so the large model fits the existing index.
Index rebuilt (106 chunks). Also: service filter on all five dashboards, read-only Grafana
user `reviewer` (GRAFANA_VIEWER_PASSWORD in .env; monitoring/grafana/create_viewer.sh, run
by start.sh), infra/vm/env.sh shared by start.sh and `incident_drill.py --ssh`, demo guides
docs/monitoring-demo.md and docs/monitoring-walkthrough.md.
