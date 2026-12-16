# CodeGuardian AI

An agentic AI code reviewer on Microsoft Azure. It scans Python repositories,
finds vulnerabilities, bugs, code smells and errors, writes a review-ready report,
and gates every pull request: a PR is approved only when it has no blocking findings.

**Design rule:** static analysers find the evidence, the LLM explains and validates
it, and plain code makes the merge decision.

- Architecture overview: [`docs/codeguardian-architecture.html`](docs/codeguardian-architecture.html)
- Architecture explained (presenter guide): [`docs/CodeGuardian AI architecture explained.docx`](docs/)
- Project brief: `CodeGuardian_AI_Capstone_Project_Document 1.docx`

## Build status

| Phase | What | Status |
|---|---|---|
| 1 | Azure foundation | **Done**: Foundry (gpt-4.1-mini, text-embedding-3-small), AI Search, Cosmos DB, and (Phase 12) ACR, Log Analytics, Container Apps, storage, Key Vault, managed identity. The managed identity's role assignments could not be made (Contributor-only account), so services use keys from Key Vault; see `docs/security-review.md` |
| 2 | Repository, environment, shared schema | **Done** |
| 3 | MCP servers (repo, analysis, GitHub) | **Done**: static baseline 17/24 defects, 9/9 vulnerabilities, 0 false positives |
| 4 | RAG knowledge base | **Done**: 106 chunks in Azure AI Search, retrieval test 10/10 (target 9/10) |
| 5 | Scanner agent (LangChain + MCP + RAG) | **Done**: 9/9 vulnerabilities every run; mean 19.7/24 defects, 0.7 false positives over 3 runs |
| 6 | Validation agents | **Done**: 0 false positives after validation in 6/6 runs, no real defects lost; 7/7 planted bad candidates handled; corrupted report caught 4/4 every run |
| 7 | Memory (Cosmos DB) | **Done**: findings history with new/existing/fixed, feedback API, suppression, LangGraph checkpointer; checkpoint in `evaluation/results/phase7/checkpoint.md` |
| 8 | LangGraph orchestrator | **Done**: graph with parallel scan branches, report retry loop, human review, checkpointer and API; checkpoint in `evaluation/results/phase8/checkpoint.md` |
| 9 | A2A services | **Done**: five agents as A2A services in Docker Compose, signed internal tokens, one correlation id across all hops, retry-once then fail closed; checkpoint in `evaluation/results/phase9/checkpoint.md` |
| 10 | Pull request gate | **Done**: signed webhook, PR-mode scan of changed and neighbouring files, check/status and review on GitHub, recorded override; checkpoint in `evaluation/results/phase10/checkpoint.md` |
| 11 | Foundry Agent Service, Agent Framework | **11B done**: MAF workflows (sequential, concurrent) and MAF PR Gate agent, comparison in `docs/maf-vs-langgraph.md`; **11A built, live run waiting for the Azure AI User role** (`evaluation/results/phase11/checkpoint.md`) |
| 12 | Deployment on Azure Container Apps | **Done**: `infra/deploy.sh` (ACR Tasks, Key Vault, managed identity, Azure Files, 9 apps); a real PR gated end to end with logs in Log Analytics (`evaluation/results/phase12/checkpoint.md`) |
| 13 | Observability, security, evaluation | **Done**: token budget per scan, OpenTelemetry metrics to Application Insights with a workbook and budget alert (`infra/observability.sh`), prompt/RAG experiments, 10-PR test set (10/10 correct approve or block with diff-aware gating, both prompt-injection PRs blocked), security review (`docs/security-review.md`); evaluation sheet in `evaluation/results/phase13/evaluation-sheet.md` |
| 14 | Demo, documentation, handover | **Done**: HTML/PDF reports (`/scans/{id}/report.html`, `scripts/render_report.py`), sample reports in `evaluation/results/phase14/`, design note (`docs/design-note.md`), 20-minute demo script (`docs/demo-script.md`) |
| v1.1 13-17 | Monitoring and observability (project document v1.1) | **Built and tested locally** with Prometheus, Grafana, Loki, Tempo and Alertmanager in containers (trainer's instruction: no Azure Monitor): metric catalogue, end-to-end traces, structured logs with trace ids, error taxonomy, `/health` + `/ready`, five Grafana dashboards, 14 alert rules + SLOs, runbook, error catalogue, query pack, incident-drill script (`docs/monitoring.md`, `monitoring/`). Azure VM deployment script ready (`infra/vm/`), not run yet |

## Architecture

```mermaid
flowchart LR
  GH[GitHub pull request] -- signed webhook --> O
  U[Developer / API client] -- bearer token --> O
  subgraph ACA[Azure Container Apps environment]
    O[Orchestrator<br/>LangGraph + API<br/>external HTTPS]
    subgraph Agents[A2A agents, internal]
      S[Scanner]
      V[Code Validation]
      R[Report]
      RV[Report Validation]
      G[PR Gate]
    end
    subgraph MCP[MCP servers, internal]
      RM[repo-mcp]
      AM[analysis-mcp<br/>Semgrep, Bandit, pip-audit,<br/>Gitleaks, Ruff]
      GM[github-mcp]
    end
    O -- A2A --> S & V & R & RV & G
    S & V & RV --> RM
    S --> AM
    G --> GM
    O --> GM
  end
  S & V & RV --> AOAI[Azure OpenAI<br/>gpt-4.1-mini]
  S & V --> SRCH[Azure AI Search<br/>security knowledge]
  O & V --> COS[Cosmos DB<br/>findings, feedback, runs]
  GM -- check / status, review --> GH
  KV[Key Vault] -. secrets via managed identity .-> ACA
  ACA -. logs, metrics .-> MON[Log Analytics +<br/>Application Insights]
```

Scan workflow (LangGraph): `prepare_repo` → parallel `scan` branches → `validate_findings`
→ `build_report` → `validate_report` (rebuild once, then fail) → full scan: `publish`;
PR: `decide_pr` → `publish` → `human_review` (blocked PRs, optional override). Any error,
timeout or exhausted budget goes to `fail`, which blocks the PR. Interactive diagram and
walkthrough: [`docs/codeguardian-architecture.html`](docs/codeguardian-architecture.html).

## Repository layout

```
common/                   shared package used by every service
  a2a_auth.py             signed internal tokens for agent-to-agent calls
  models.py               Finding schema, severity, fingerprint
  report.py               JSON report draft and its summary counts
  config.py               settings from environment / .env (Appendix B)
  logging.py              JSON logs with secret masking and scan_id
mcp_servers/               tools for agents, one container each (section 4.7)
  server_base.py          shared host/port, /health, DNS-rebinding guard
  repo_mcp/               clone, list, read line ranges, search, hash (sandboxed paths)
  analysis_mcp/           Semgrep, Bandit, pip-audit, Gitleaks, Ruff -> Finding JSON
    rules/                CodeGuardian Semgrep rules (offline, deterministic)
  github_mcp/             PR files and diff, check runs, reviews, comments
rag/                      security knowledge base (section 4.6)
  data/                   OWASP, CWE, language guides, org standards, fix patterns (SOURCES.md)
  documents.py            front matter + heading-based chunking with overlap
  index_schema.py         Azure AI Search index (vector + filterable metadata)
  ingest.py               chunk, embed, upload; removes stale chunks
  retrieve.py             retrieve(query, language, k): hybrid keyword + vector search
  tool.py                 LangChain tool security_knowledge_search
services/
  scanner_agent/          Repo Scanner Agent (Phase 5)
    agent.py              planning loop: inventory, static analysis, rank, LLM review, merge
    analyst.py            per-file tool-use loop ending in structured SubmitFindings
    prompts.py            system prompt (untrusted-data rule) and CandidateFinding schema
    evidence.py           rejects findings whose quoted code is not in the file
    merge.py              static + LLM merge without double counting
    planner.py            source-file filter and risk ranking
    toolbox.py            MCP tools via langchain-mcp-adapters, RAG tool, call/time budget
  code_validator_agent/   Code Validation Agent (Phase 6A)
    validator.py          evidence check, feedback memory, LLM verdicts, decision rules
    memory.py             developer feedback (false positive / accepted risk); Cosmos in Phase 7
  report_validator_agent/ Report Validation Agent draft (Phase 6B)
    checks.py             mechanical checklist in plain Python
    agent.py              LLM judgement checks (explanation, fix, wording)
  memory/                 long-term memory (Phase 7)
    store.py              Cosmos DB (findings, feedback, runs; partition /repo) + in-memory
    history.py            new / existing / fixed tagging by fingerprint
    checkpointer.py       LangGraph checkpointer (short-term state survives restarts)
  feedback_api/app.py     FastAPI: mark findings false positive / accepted risk / fixed
  scan_pipeline/          sequential scan -> validate -> remember -> report -> check
  agents/                 the five agents as A2A services (Phase 9)
    skills.py             each agent's skills, JSON in / JSON out
    cards.py              agent cards: name, description, skills, endpoint, auth
    server.py             A2A Python SDK + FastAPI app per agent, token check
    gateway.py            Orchestrator side: in-process or A2A calls, retry, trace
  foundry/                Report Validation Agent on Foundry Agent Service (Phase 11A)
  maf/                    Microsoft Agent Framework: workflows and PR Gate agent (Phase 11B)
  orchestrator/           LangGraph workflow (Phase 8)
    graph.py              nodes, conditional edges, fan-out, retry loop, human review
    state.py              ScanState (section 4.8) with reducers for parallel branches
    service.py            runs graphs in the background; status from the checkpointer
    api.py                POST /scans, GET /scans/{id}, /report, /review
    webhook.py            POST /webhooks/github: signature, events, dedupe, PR intake
  pr_gate_agent/publisher.py  check run or commit status + review on GitHub, failures
  pr_gate_agent/policy.py deterministic approve / block decision (section 4.4)
scripts/
  mcp_smoke_test.py       end-to-end check of the running MCP servers
  phase7_checkpoint.py    scans twice with a false-positive decision in between
  phase8_checkpoint.py    full scan, broken report and PR review through the API
  phase9_checkpoint.py    Compose run: trace across A2A agents, stopped-agent failure
  phase10_checkpoint.py   two real PRs (SQL injection, docs) through the gate
docker-compose.yml        local multi-service run
evaluation/
  seeded_repo/            deliberately vulnerable test code (scan input only)
  ground_truth.csv        every planted defect: file, line, category, severity, CWE
  evaluate.py             precision, recall and F1 against the ground truth
  rag_questions.csv       10 retrieval test questions with expected sources
  validator_challenge.json  planted bad candidates the Code Validation Agent must reject
  rag_eval.py             retrieval checkpoint; results in results/rag_retrieval_results.csv
  results/                evaluation sheets and raw scanner output (scanner_baseline.md)
tests/                    pytest suite
docs/                     architecture page and presenter guide
```

Folders for agents, the orchestrator and infrastructure are added as each phase
starts (layout from Appendix A of the guide).

## Configuration reference

Every setting is an environment variable (read from `.env` locally; in Azure, plain
settings are app settings and secrets are Key Vault references, see `infra/render_apps.py`).
Defaults are in `common/config.py`; `.env.example` lists them with comments.

| Variable | Default | Used by | Purpose |
|---|---|---|---|
| `AOAI_ENDPOINT`, `AOAI_API_VERSION` | - | agents, RAG | Azure OpenAI endpoint (v1 endpoint works without a version) |
| `AOAI_API_KEY` | - (secret) | agents, RAG | Key fallback when the identity has no data-plane role |
| `CHAT_DEPLOYMENT`, `EMBED_DEPLOYMENT` | `chat`, `embed` | agents, RAG | Deployment names (not model names) |
| `SEARCH_ENDPOINT`, `SEARCH_INDEX` | -, `security-knowledge` | scanner, validator | Azure AI Search knowledge base |
| `SEARCH_API_KEY` | - (secret) | scanner, validator | Key fallback for Search |
| `COSMOS_ENDPOINT`, `COSMOS_DB` | -, `codeguardian` | orchestrator, validator | Memory; without an endpoint memory is in-process |
| `COSMOS_KEY` | - (secret) | orchestrator, validator | Key fallback for Cosmos DB |
| `REPO_MCP_URL`, `ANALYSIS_MCP_URL`, `GITHUB_MCP_URL` | - | agents, orchestrator | MCP server endpoints (`http://…/mcp`) |
| `A2A_ENABLED` | `false` | orchestrator | Call agents over A2A instead of in-process |
| `A2A_SHARED_SECRET` | - (secret) | orchestrator, agents | Signs agent-to-agent tokens; agents refuse calls without it |
| `A2A_TIMEOUT_SECONDS`, `A2A_RETRIES` | `180`, `1` | orchestrator | Per call (scanning gets 3x); retries before failing closed |
| `SCANNER_A2A_URL`, `VALIDATOR_A2A_URL`, `REPORT_A2A_URL`, `REPORT_VALIDATOR_A2A_URL`, `PRGATE_A2A_URL` | - | orchestrator | Agent endpoints |
| `A2A_HOST`, `A2A_PORT`, `A2A_PUBLIC_URL` | `127.0.0.1`, per agent, - | agents | Where an agent listens and the URL in its card |
| `ORCHESTRATOR_API_TOKEN` | - (secret) | orchestrator | Bearer token for the API |
| `WEBHOOK_SECRET` | - (secret) | orchestrator | GitHub webhook HMAC secret |
| `PUBLIC_BASE_URL` | - | orchestrator | Base of report links posted on PRs |
| `OVERRIDE_REVIEWERS` | empty | orchestrator | GitHub logins allowed to override a block |
| `GATE_SCOPE` | `changed` | orchestrator | `changed`: only findings in the PR's changed lines block; `all`: any finding in the scanned files |
| `GITHUB_TOKEN`, `GITHUB_READ_TOKEN`, `GITHUB_WRITE_TOKEN` | - (secret) | github-mcp | Fine-grained token; separate read/write tokens optional |
| `GITHUB_APP_ID`, `GITHUB_PRIVATE_KEY` | - (secret) | github-mcp | GitHub App instead of a token (check runs, short-lived tokens) |
| `MAX_FILES`, `MAX_LLM_FILES` | `200`, `12` | scanner | Files inventoried; files sent to the LLM per scan |
| `MAX_TOKENS_PER_FILE`, `MAX_TOOL_CALLS`, `MAX_TOOL_ROUNDS_PER_FILE` | `6000`, `120`, `4` | scanner | Per-file and per-scan tool limits |
| `MAX_TOKENS_PER_SCAN` | `400000` | orchestrator | LLM token budget across all agents; running out fails closed |
| `SCAN_TIMEOUT_SECONDS`, `LLM_CONCURRENCY` | `600`, `4` | orchestrator, scanner | Time budget per scan; parallel LLM calls |
| `SCAN_GROUPS`, `REPORT_MAX_RETRIES` | `3`, `1` | orchestrator | Parallel scan branches; report rebuilds before failing |
| `SCANNER_PROMPT_VERSION`, `RAG_TOP_K` | `v2`, `4` | scanner | Prompt version; knowledge passages per lookup (0 = no RAG) |
| `REPORT_VALIDATOR_BACKEND` | `local` | report-validator-agent | `foundry` uses the Foundry-hosted agent (Phase 11A) |
| `FOUNDRY_PROJECT_ENDPOINT`, `FOUNDRY_AGENT_ID`, `REPO_MCP_PUBLIC_URL` | - | report-validator-agent | Foundry project, agent, and a repo-mcp URL Foundry can reach |
| `CHECKPOINT_PATH`, `REPORT_DIR` | `.state/…` | orchestrator | SQLite checkpoints; stored reports |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` | - (secret in Azure) | all services | Send metrics to Application Insights; no-op when empty |
| `LLM_PRICE_INPUT_PER_M`, `LLM_PRICE_OUTPUT_PER_M` | `0.40`, `1.60` | orchestrator, agents | USD per million tokens for the cost metric |
| `LLM_DENY_PATTERNS` | secrets, keys, customer data | scanner, validator | Comma-separated globs of files never sent to the model (static tools still scan them); empty = off. Defaults in `common/denylist.py` |
| `LOG_LEVEL` | `INFO` | all | JSON logs; secrets are masked |
| `ORCHESTRATOR_ALLOW_LOCAL`, `ORCHESTRATOR_ALLOW_FAULTS` | off | orchestrator | Development only: local folders as sources, fault injection |
| `FEEDBACK_API_TOKEN` | - (secret) | feedback API | Bearer token for developer feedback |
| `MCP_HOST`, `MCP_PORT`, `MCP_ALLOWED_HOSTS` | `127.0.0.1`, per server, - | MCP servers | Listen address; accepted Host headers |
| `CG_WORK_ROOT`, `CG_LOCAL_IMPORT_ROOT`, `CG_ALLOWED_GIT_HOSTS`, `CG_TOOL_TIMEOUT` | -, -, `github.com`, `300` s | repo-/analysis-mcp | Workspace, local import folder, allowed clone hosts, analyser timeout |
| `BLOB_ACCOUNT_URL`, `REPORT_CONTAINER`, `KEYVAULT_URL` | - | - | Reserved; not used (reports are on the `state` share, secrets come from Key Vault references) |

## Local setup (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item .env.example .env   # then fill in values; never commit .env
pytest
ruff check .
```

Optional: `pre-commit install` adds Ruff and Gitleaks checks to every commit.

## RAG knowledge base (Phase 4)

Needs `AOAI_ENDPOINT`, `EMBED_DEPLOYMENT`, `SEARCH_ENDPOINT` and `SEARCH_INDEX` in `.env`.
Access uses Entra ID (`az login` or managed identity) when the identity has the data roles
*Cognitive Services OpenAI User* and *Search Index Data Contributor*; otherwise set
`AOAI_API_KEY` and `SEARCH_API_KEY` in `.env` (never in code or git).

```powershell
python -m rag.ingest --dry-run     # chunk only: counts and token sizes
python -m rag.ingest               # create/update the index, embed and upload
python -m evaluation.rag_eval      # 10-question retrieval checkpoint (target 9/10)
```

Each section, CWE entry, organisation rule or fix pair is one chunk (40-240 tokens with
the current documents); sections longer than 800 tokens are split with 12% overlap.
Retrieval runs keyword and vector search together and filters by language (passages
tagged `any` always match). Agents use it through the `security_knowledge_search`
LangChain tool, which returns numbered passages with source citations.

## Scanner agent (Phase 5)

Needs the MCP servers running (`docker compose up -d`) and the Azure settings from Phase 4
plus `CHAT_DEPLOYMENT`.

```powershell
python -m services.scanner_agent --local seeded_repo --repo-id seeded --score
python -m services.scanner_agent --url https://github.com/<org>/<repo> --ref main
```

The agent lists the repository, runs every static analyser once, ranks source files by
risk (path keywords, repo-wide pattern searches, static findings) and sends the top
`MAX_LLM_FILES` files to the LLM. For each file the model may read other files, search
the repository and query `security_knowledge_search`, then must return findings through
the structured `SubmitFindings` tool. Code, not the model, sets each finding's file path,
and a finding is kept only if its quoted code exists in that file (line numbers are
corrected to where it is). Limits: `MAX_FILES`, `MAX_LLM_FILES`, `MAX_TOKENS_PER_FILE`,
`MAX_TOOL_CALLS`, `MAX_TOOL_ROUNDS_PER_FILE`, `SCAN_TIMEOUT_SECONDS`. A run that hits a
limit or loses a tool is marked `complete=false`, which the PR gate treats as a failure.
Results: [`evaluation/results/scanner_baseline.md`](evaluation/results/scanner_baseline.md).

## Validation agents (Phase 6)

```powershell
# validate a scanner run, score before/after, and write a report draft
python -m services.code_validator_agent --scan evaluation/results/phase6/scan1.json `
    --local seeded_repo --repo-id seeded --score
# check the report draft, plus a deliberately corrupted copy
python -m services.report_validator_agent --report evaluation/results/phase6/report_scan1.json `
    --local seeded_repo --repo-id seeded --corrupt
```

**Code Validation Agent.** For each candidate it reads 30-60 lines around the finding
through repo-mcp and rejects it if the evidence is not at the reported lines; suppresses
it if developer feedback marked the same fingerprint (or rule and path pattern) as a
false positive or accepted risk; then asks the LLM, per file, whether each finding is
real, reachable and unmitigated, with severity, confidence and a justification. Plain
code applies the decision: false positives and confidence below 0.5 are rejected, a
severity moves at most one level unless a mitigation was found, a vulnerability keeps
its category, code smells stay at most minor. If judgement fails for a file, its findings
stay unvalidated and the run is incomplete, so the gate fails closed.

**Report Validation Agent (draft).** Mechanical checks in Python: required fields, paths
exist, lines within the file, evidence at the cited lines, summary counts equal the
detail, no duplicates, well-formed CWE/OWASP ids (a missing reference is a warning). The
LLM only judges whether each explanation matches the code, whether the fix is
appropriate and whether the wording is clear. The result is approved, or a list of
defects for the Report Generator. Results: `evaluation/results/phase6_results.md`.

## Deployment to Azure Container Apps (Phase 12)

```bash
az login
RG=Azure LOCATION=eastus SUFFIX=maulic bash infra/deploy.sh      # BUILD=local to use docker
RG=Azure SUFFIX=maulic bash infra/destroy.sh                      # remove it again
```

`infra/deploy.sh` is repeatable: it creates what is missing and updates every app to the
images of the current git commit.

- **Images**: built with ACR Tasks (`az acr build`) and tagged with the git commit id.
- **Apps**: the Orchestrator has external HTTPS ingress (API and `/webhooks/github`); the
  five agents and three MCP servers have internal ingress only and call each other as
  `http://<app>` inside the environment. Agents scale 0 to 5 replicas on HTTP concurrency;
  the Orchestrator runs one replica (in-process run tasks, single-writer checkpoint).
- **Secrets**: read from `.env` into Key Vault and referenced by each app through one
  user-assigned managed identity (Key Vault access policies, so no role assignment is
  needed); each app gets only the secrets it uses. The registry pull password is also a
  Key Vault secret.
- **Storage**: Azure Files share `work` is mounted by repo-mcp (clones) and analysis-mcp
  (scans); share `state` holds the Orchestrator's checkpoints and reports.
- **Logs**: every container logs JSON to the environment's Log Analytics workspace; query
  `ContainerAppConsoleLogs_CL` and filter on the scan id.

## Observability, security and evaluation (Phase 13)

```powershell
docker compose up -d repo-mcp analysis-mcp
python scripts/phase13_experiments.py          # 5 prompt/RAG configurations x 2 runs (~25 min)
python scripts/phase13_pr_testset.py           # 10 pull requests through the graph (~10 min)
```

```bash
# Azure Cloud Shell, after the Phase 13 commit is pushed and pulled there
RG=Azure SUFFIX=maulic BUDGET_EMAIL=<your e-mail> bash infra/observability.sh
RG=Azure SUFFIX=maulic bash infra/deploy.sh    # new image tag; apps get the connection string
```

- **Cost controls**: `MAX_TOKENS_PER_SCAN` (default 400,000) is shared by every agent in a
  scan; each call gets what is left, and a scan that runs out fails closed. File, tool-call
  and time limits as before. A monthly Azure budget (`budget-codeguard-<suffix>`, filtered
  to this deployment's resources because the resource group is shared) e-mails at 80%
  actual and 100% forecast.
- **Metrics** (`common/telemetry.py`, OpenTelemetry): scan duration, scans by mode,
  status and decision, findings by severity, validator rejections, LLM tokens and
  estimated cost per agent, tool calls. Exported to Application Insights when
  `APPLICATIONINSIGHTS_CONNECTION_STRING` is set, a no-op otherwise. The workbook
  `CodeGuardian AI` (`infra/workbook.json`) shows scans per day, average duration, block
  rate, validator rejection rate and cost per scan.
- **Experiments**: `SCANNER_PROMPT_VERSION` (v1, v2) and `RAG_TOP_K` (0 = no RAG, 3, 4, 6);
  results in `evaluation/results/phase13/experiments.md`.
- **10-PR test set**: SQL injection, command injection, hard-coded key, vulnerable
  dependency, docs-only, clean refactor, smell-only, two prompt-injection PRs and a clean
  feature, each through the graph in PR mode; results in
  `evaluation/results/phase13/pr_testset.md`.
- **Security review**: `docs/security-review.md` (ingress, identity and secrets,
  containers and pip-audit results, LLM risks, known gaps).

## Monitoring and observability (v1.1)

Full description, local run, VM deployment and the incident drill: [`docs/monitoring.md`](docs/monitoring.md).

```powershell
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d --build
# Grafana http://localhost:3000 · Prometheus :9090 · Alertmanager :9093 · UI :8000
python scripts/incident_drill.py --scenario all
```

- **Metrics** (`common/telemetry.py`): the section 7.3 catalogue (`cg.scans.total`,
  `cg.llm.tokens`, `cg.pr.decisions`, ...) on `/metrics` (:9464) for Prometheus.
- **Traces**: one trace per scan across every service (W3C `traceparent` on A2A, MCP,
  OpenAI and GitHub calls) to Tempo; Grafana shows the service graph.
- **Logs**: JSON lines with `service`, `event`, `trace_id`, `scan_id`, `error_code`, shipped
  by Promtail to Loki; secrets masked, never code or prompts.
- **Errors**: taxonomy codes (`common/errors.py`, `monitoring/error_catalogue.md`) on logs,
  spans, metrics and run records; `/health` and `/ready` on every service.
- **Dashboards** (`monitoring/grafana/`): Platform Health, Agent Performance, LLM Usage and
  Cost, PR Gate and Quality, Errors and Logs; community dashboards 1860 (Node Exporter Full)
  and 14282 (cAdvisor) by import.
- **Alerts** (`monitoring/prometheus/rules/`): 14 rules and 5 SLOs; Alertmanager sends them
  to the orchestrator (UI → **Alerts**) and optionally e-mail or Teams. Runbook:
  `monitoring/runbook.md`.
- **Azure VM** (`infra/vm/`): Ubuntu + Docker, everything in containers with
  `restart: unless-stopped`, Caddy for HTTPS (only the webhook and `/health` public).

## Reports, demo and handover (Phase 14)

**Demo UI.** The orchestrator serves a web UI at `/ui` (`/` redirects there):
`http://localhost:8000` with Docker Compose, or the orchestrator's Azure URL after a
deploy. Enter `ORCHESTRATOR_API_TOKEN` when asked; it is kept in that browser tab only.
Pages: dashboard, new scan (seeded demo repo when local sources are allowed, or any
public GitHub URL), scan view (live pipeline, A2A trace, tokens and cost, embedded HTML
report, findings with *Mark false positive* and *Re-scan*), pull requests with the
reviewer override, agents, memory (recorded decisions) and evaluation. Static files in
`services/orchestrator/ui/` (no build step, no external requests, strict CSP). The
"Full report" link posted on pull requests opens the scan in this UI.

```powershell
# HTML report of a stored scan (also served at GET /scans/{id}/report.html, with the API token)
python scripts/render_report.py report.json --html report.html --pdf report.pdf   # PDF via Edge/Chrome
python scripts/phase14_sample_report.py      # full scan of the seeded repo -> evaluation/results/phase14/
python scripts/demo.py scan                  # demo helper (Docker Compose): scan, save, open the report
```

- The HTML report follows the report specification (section 7): executive summary,
  scope and method, overview with the top 5 risky files, detailed findings, suppressed
  findings, dependency and secret scan (masked), code quality, recommendations
  (fix first / next / backlog), validation record and an appendix with configuration,
  agent trace and the raw JSON. It is one printable page with no scripts, served with a
  restrictive Content-Security-Policy; every value is escaped and secrets are masked.
- Sample reports: `evaluation/results/phase14/sample_report.{json,html,pdf}`.
- Knowledge citations: a validated finding with a CWE cites the knowledge-base passages
  the Code Validation Agent was given for that CWE ("Knowledge sources: …"), when the
  knowledge base has passages tagged with it (up to 4 CWEs looked up per file).
- LLM deny-list (`LLM_DENY_PATTERNS`): secrets, keys and customer-data files are never
  sent to the model; static analysers still scan them and findings in them are
  confirmed by evidence only.
- MCP servers report tool-call counts and durations (`codeguardian.mcp.*`).
- CI (`.github/workflows/ci.yml`): Ruff, pytest, Gitleaks over the full history and
  pip-audit on every image's requirements, on each push and pull request.
- Illustrated demo and operations guide (architecture, workflow, daily start-up, demo
  steps with screenshots, troubleshooting): [`docs/guide/CodeGuardian_Demo_Guide.pdf`](docs/guide/CodeGuardian_Demo_Guide.pdf).
- Design note: [`docs/design-note.md`](docs/design-note.md). Demo script (20 minutes,
  preparation, fallbacks, cleanup): [`docs/demo-script.md`](docs/demo-script.md).

## Foundry and Microsoft Agent Framework (Phase 11)

**11A, Report Validation Agent on Foundry Agent Service.** `python -m services.foundry
create` creates the `report-validator` prompt agent in the Foundry project (checklist as
instructions, JSON output, repo-mcp as an MCP tool when `REPO_MCP_PUBLIC_URL` is set).
With `REPORT_VALIDATOR_BACKEND=foundry` the Report Validation Agent runs the mechanical
checks in Python and asks the Foundry agent for the judgement checks; no verdict means no
approval. Foundry Agent Service needs Microsoft Entra ID with the **Azure AI User** role
(`python -m services.foundry check` tells you if it is missing).

**11B, Microsoft Agent Framework.**

```powershell
docker compose up -d repo-mcp analysis-mcp github-mcp
python -m services.maf workflow --variant sequential --score
python -m services.maf workflow --variant concurrent --score
python -m services.maf pr-gate          # dry run: GitHub calls recorded, not sent
```

The concurrent workflow runs the security analysers and the quality scan (Ruff + LLM
review) in parallel and merges them with a fan-in edge. The MAF PR Gate agent must call a
policy tool whose inputs are bound in code, then the github-mcp publishing tools; code
checks the decision and that every planned call succeeded. Comparison with LangGraph:
[`docs/maf-vs-langgraph.md`](docs/maf-vs-langgraph.md).

## Pull request gate (Phase 10)

1. GitHub sends `pull_request` events to `POST /webhooks/github` (set the same
   `WEBHOOK_SECRET` in GitHub and `.env`). The signature is checked before anything
   else; only opened, synchronize and reopened events of non-draft PRs start a scan;
   repeated deliveries and commits are ignored.
2. The Orchestrator marks the PR as being scanned, fetches the changed files and the
   diff through github-mcp, and runs the workflow in PR mode on the changed files plus
   files that call functions the diff changed. If the branch moved since the event, the
   scan fails closed.
3. `pr-gate-agent` applies the policy (section 4.4) and posts the result. The gate is
   diff-aware (Phase 13, `GATE_SCOPE=changed`): only critical/major vulnerabilities, bugs
   and errors within 3 lines of a line the PR added, edited or deleted block it; the
   same findings in code the PR did not touch (or in neighbouring files scanned for
   context) are listed under **Pre-existing** and do not block. A changed file without
   line information in the diff counts as changed everywhere; without a diff, or with
   `GATE_SCOPE=all`, every finding counts.

| Decision | GitHub App | Personal token |
|---|---|---|
| block | check run `CodeGuardian AI` failure, annotations on the lines, review REQUEST_CHANGES | commit status `CodeGuardian AI` failure, review REQUEST_CHANGES |
| approve (with warnings) | check run success (warnings annotated), review APPROVE | commit status success, review APPROVE |
| scan failed | check run failure, re-run required | status error, re-run required |

   GitHub does not let anyone approve or request changes on their own pull request; such
   reviews are posted as comments with the same text (the status still controls merging).
4. A blocked PR waits for an optional override: `POST /scans/{id}/review` with
   `{"action": "override", "reviewer": "<login in OVERRIDE_REVIEWERS>", "reason": ...}`
   re-posts the result as approved and stores the override with the run in Cosmos DB.
5. Turn on branch protection for `main` and require the `CodeGuardian AI` check, so the
   merge button follows the gate.

Authentication: `GITHUB_APP_ID` + `GITHUB_PRIVATE_KEY` (recommended: check runs, bot
reviews) or `GITHUB_TOKEN` (fine-grained, the test repository only: Contents read, Pull
requests read and write, Commit statuses read and write).

## A2A services (Phase 9)

```powershell
docker compose up -d --build      # MCP servers, five agents, orchestrator
$token = (Select-String '^ORCHESTRATOR_API_TOKEN=(.*)' .env).Matches.Groups[1].Value
Invoke-RestMethod -Method Post http://127.0.0.1:8000/scans -Headers @{Authorization="Bearer $token"} `
  -ContentType application/json -Body '{"local":"seeded_repo","repo_id":"seeded"}'
python scripts/phase9_checkpoint.py
```

| Agent (A2A) | Skills in its card | Uses |
|---|---|---|
| scanner-agent | plan_scan, scan_files, scan_diff | repo-mcp, analysis-mcp, Azure OpenAI, AI Search |
| validator-agent | validate_findings | repo-mcp, Azure OpenAI, AI Search, Cosmos (feedback) |
| report-agent | build_report | nothing external |
| report-validator-agent | validate_report | repo-mcp, Azure OpenAI (optional judgement) |
| pr-gate-agent | decide_pr, publish_result | github-mcp (Phase 10) |

- Each agent runs the A2A Python SDK (1.4) in its own FastAPI service and container,
  serves its agent card at `/.well-known/agent-card.json` and takes A2A tasks over
  JSON-RPC. Input and output are JSON text parts (exact numbers).
- With `A2A_ENABLED=true` the Orchestrator discovers each card, checks the skill is
  offered, sends the task and reads the `result` artifact. The scan id is the A2A
  context id and is in every log line, so one id traces a run across all services;
  each hop (agent, skill, task id, time, attempts) is also stored in the run's `trace`.
- Calls carry a short-lived token signed with `A2A_SHARED_SECRET` for that one agent;
  agents accept only the Orchestrator as caller. Agents publish no ports in Compose.
  Each container gets only the settings it needs.
- A call that times out or cannot connect is retried once (`A2A_RETRIES`), then the
  node fails and the workflow fails closed; PR mode blocks without asking the
  (possibly down) PR gate agent.
- Without `A2A_ENABLED` the same skills run in-process (tests and local development).

## Orchestrator (Phase 8)

```powershell
$env:ORCHESTRATOR_ALLOW_LOCAL = "1"        # allow scanning folders mounted in repo-mcp
uvicorn services.orchestrator.api:app --port 8000
Invoke-RestMethod -Method Post http://localhost:8000/scans -ContentType application/json `
  -Body '{"local":"seeded_repo","repo_id":"seeded"}'
Invoke-RestMethod http://localhost:8000/scans/<scan_id>
```

```
prepare_repo ──Send per file group──▶ scan ×N (parallel) ──▶ validate_findings ──▶ build_report
      │                                                                          ▲      │
      └─ error / time budget ─▶ fail ◀── retries used up ── validate_report ─────┘◀─────┘
                                                              │ approved
                                   full scan ─▶ publish ◀─────┤
                                   PR ─▶ decide_pr ─▶ (blocked by findings) human_review ─▶ publish
```

- **State** follows section 4.8; parallel branches merge `candidate_findings` and
  `group_reports` with an `operator.add` reducer.
- **Fan-out**: `prepare_repo` runs the inventory, static analysis and ranking once, then
  splits the files chosen for LLM review into `SCAN_GROUPS` groups (by directory) and
  sends one `scan` branch per group.
- **Retry**: a rejected report goes back to `build_report` up to `REPORT_MAX_RETRIES`
  times; a defect in the report entry itself is fixed by rebuilding, a defect in the
  underlying finding (wrong path, lines or evidence) leaves that finding out. Then `fail`.
- **Fail closed**: every node checks the global time budget (`SCAN_TIMEOUT_SECONDS`) and
  turns exceptions into a route to `fail`; in PR mode `fail` sets the decision to block.
- **Human review**: a PR blocked by findings pauses at `human_review` (LangGraph
  `interrupt`); `POST /scans/{id}/review` with `override` or `keep_block` resumes it.
- **Checkpointer**: SQLite (`CHECKPOINT_PATH`); status is read from the checkpoint, and
  interrupted runs resume when the API restarts.

## Memory and feedback (Phase 7)

Set `COSMOS_ENDPOINT` (and `COSMOS_KEY` unless your identity has the *Cosmos DB Built-in
Data Contributor* role). The database and its `findings`, `feedback` and `runs`
containers (partition key `/repo`) are created on first use. Without `COSMOS_ENDPOINT`
an in-memory store is used.

```powershell
python -m services.scan_pipeline --local seeded_repo --repo-id seeded --out report.json
uvicorn services.feedback_api.app:app --port 8300    # set FEEDBACK_API_TOKEN to require a token
python scripts/phase7_checkpoint.py                  # scan, mark a false positive, scan again
```

Mark a finding (any finding id from a report) as a false positive:

```powershell
Invoke-RestMethod -Method Post http://localhost:8300/feedback -ContentType application/json `
  -Body '{"repo":"seeded","decision":"false_positive","finding_id":"ruff-7ae1db0899","user":"me","reason":"why"}'
```

Each finding is remembered by its fingerprint (rule, file path, hash of the normalised
code), so reports tag findings as **new** or **existing** and list findings **fixed**
since the last scan (only after a complete scan of that file). Feedback with decision
false positive or accepted risk suppresses matching findings: they leave the main list
and appear in the report's `suppressed` appendix. LLM findings share the rule id
`llm-review`, so their identity depends on file and code, not on wording.

## Running the MCP servers (Phase 3)

```powershell
docker compose up -d --build              # repo-mcp :8101, analysis-mcp :8102, github-mcp :8103
python scripts/mcp_smoke_test.py          # import the seeded repo, run all analysers, score
docker compose down
```

Each server speaks MCP over streamable HTTP at `http://localhost:<port>/mcp` and has a
`/health` endpoint. Explore the tools with the MCP Inspector:
`npx @modelcontextprotocol/inspector` and connect to `http://localhost:8101/mcp`.

Safety built in: repo-mcp rejects any path that leaves a repository (including
symlinks) and only clones https URLs from allowed hosts; analysis-mcp reads the
workspace read-only and never installs or runs scanned code; github-mcp uses a
read token for reads and a separate write token for checks and reviews, and masks
secrets in everything it posts. Ports are bound to localhost only.

For github-mcp, put `GITHUB_READ_TOKEN` and `GITHUB_WRITE_TOKEN` (or a single
`GITHUB_TOKEN` for testing) in `.env`. Phase 10 replaces them with GitHub App tokens.

## Scoring a scan against the seeded repository

```powershell
python -m evaluation.evaluate path\to\findings.json --strict
```

`findings.json` is a list of Finding objects (or a report with a `findings` key).
Targets from the guide: recall at least 80% (vulnerabilities at least 90%) and
precision at least 80%.
