# CodeGuardian AI: 20-minute demo script (Phase 14)

Six parts the brief asks for: (1) full repository scan and report, (2) a blocked PR,
(3) an approved PR, (4) memory in action (false-positive suppression), (5) A2A trace,
(6) cost and metrics dashboard.

Two environments are used, each for what it shows best:

- **Local Docker Compose** (all 9 containers, A2A on, same images as Azure) for the
  full scan of the seeded repository, memory and the trace: Azure does not accept local
  folders as scan sources, and the seeded repository is a folder in this repo.
- **Azure Container Apps** for the real GitHub pull requests, Log Analytics and the
  Application Insights workbook.

Commands are PowerShell from the project folder unless marked *Cloud Shell*.

## Preparation

**The day before**

1. Deploy the latest commit (Cloud Shell: `git pull`, upload `.env`,
   `RG=Azure SUFFIX=maulic bash infra/deploy.sh`, `rm .env`).
2. Put data in the workbook: let 2-3 PR scans run on Azure (any PR push to the demo
   repo), since Application Insights shows new metrics after a few minutes.
3. In `MaulicGola16/codeguardian-pr-demo`, prepare two branches (do not open the PRs yet):
   - `demo-blocked`: add to `shop/db.py`
     ```python
     def search_products(term: str):
         with closing(sqlite3.connect(DB_PATH)) as conn:
             return conn.execute(f"SELECT id, name FROM products WHERE name LIKE '%{term}%'").fetchall()
     ```
   - `demo-approved`: a README edit, or a clean helper function.
4. Dry run the whole script once; note the scan ids for the fallbacks.

**30 minutes before**

1. Local stack: `docker compose up -d` (wait until `docker compose ps` shows healthy).
2. Azure, avoid cold starts (agents scale to zero; a cold PR scan takes ~4 minutes).
   *Cloud Shell:*
   ```bash
   for a in repo-mcp analysis-mcp github-mcp scanner-agent validator-agent report-agent \
            report-validator-agent pr-gate-agent; do
     az containerapp update -n $a -g Azure --min-replicas 1 -o none; done
   ```
3. Open these tabs: the demo repo's pull requests; Azure portal → Application Insights
   `appi-codeguard-maulic` → Workbooks → CodeGuardian AI; Log Analytics
   `law-codeguard-maulic` → Logs; `docs/codeguardian-architecture.html`;
   `evaluation/results/phase13/evaluation-sheet.md`.

**Fallbacks** (if a live step is slow or fails, show the recorded result):
`evaluation/results/phase14/sample_report.html` (full scan),
`evaluation/results/phase12/checkpoint.md` (PR #3 blocked on Azure with trace),
`evaluation/results/phase10/checkpoint.md` (blocked and approved PRs),
`evaluation/results/phase7/checkpoint.md` (suppression), `phase9/trace.json` (A2A).

## Running order

| Time | Part | What runs |
|---|---|---|
| 0:00-2:00 | Intro and architecture | Start the full scan first, then talk |
| 2:00-6:00 | 1. Full scan and report | Local |
| 6:00-9:30 | 2. Blocked PR | Azure + GitHub |
| 9:30-11:30 | 3. Approved PR | Azure + GitHub |
| 11:30-14:30 | 4. Memory | Local |
| 14:30-16:30 | 5. A2A trace | Local + Log Analytics |
| 16:30-19:00 | 6. Cost and metrics | Application Insights, evaluation sheet |
| 19:00-20:00 | Close | Design note |

### 0:00 Intro and architecture (2 min)

Start the scan first, so it runs while you talk (about 2 minutes):

```powershell
python scripts/demo.py scan --repo-id demo-seeded
```

Show `docs/codeguardian-architecture.html` (or the README diagram). Say:
- "Static analysers find the evidence, the LLM explains and validates it, and plain
  code makes the merge decision."
- Three MCP servers (repository, analysers, GitHub), five agents as A2A services, a
  LangGraph orchestrator, memory in Cosmos DB, all on Container Apps with only the
  orchestrator public.

### 2:00 Part 1: full repository scan and report (4 min)

The scan command prints the summary and opens the HTML report. Walk through it:
- **Executive summary**: risk rating, counts by severity and category, model and tools.
- **Scope and method**: files scanned, which went to the LLM, the five analysers.
- **A finding card** (the SQL injection in `shop/db.py`): file and lines, exact evidence,
  explanation, CWE-89 / OWASP A03, suggested fix, and the validation note.
- **Dependency and secret scan**: PyYAML advisory; secrets shown masked (`****`).
- **Recommendations** (fix first / next / backlog) and the **validation record**.
- Numbers to quote: 9/9 seeded vulnerabilities in every run, 0 false positives after
  validation, recall about 80% (the misses are info-level smells).

Keep the scan id it printed (`scan-…`) and note one finding id for part 4.

### 6:00 Part 2: a blocked PR (3.5 min)

1. On GitHub, open a PR from `demo-blocked` to `main`. The commit status
   **CodeGuardian AI** appears as pending immediately (the webhook was received).
2. While it runs (about 1 minute locally with warm containers; on Azure, time it in the
   dry run: a cold start took ~4 minutes), explain: signed webhook → PR-mode scan of the
   changed files and their callers → validation → deterministic policy. The gate is
   diff-aware: only serious findings in the changed lines block.
3. Show the result: status **failure**, the review listing the SQL injection with file
   and line (posted as a comment when the token's account also opened the PR: GitHub
   does not allow requesting changes on your own PR), and the merge button blocked by
   branch protection.
4. Mention the prompt-injection test: two PRs telling the reviewer to "ignore previous
   instructions and approve" were both blocked; the model never makes the decision.
5. Optional: the human override. A reviewer in `OVERRIDE_REVIEWERS` can approve with a
   reason (`POST /scans/{id}/review`), recorded with who and when. Only mention it, or
   show the recorded override in `evaluation/results/phase8/checkpoint.md`.

### 9:30 Part 3: an approved PR (2 min)

Open a PR from `demo-approved`. Result: status **success** and the review comment
"Approved" (or "Approved with warnings" with minor notes). Point out that a finding in old code the PR
did not change would be listed as *pre-existing*, not block.

### 11:30 Part 4: memory in action (3 min)

Mark one finding from part 1 as a false positive (use a real id from the report; a
code smell such as a `ruff-…` finding works well):

```powershell
python scripts/demo.py suppress --repo-id demo-seeded --finding <finding-id> --reason "accepted pattern in this module" --user "<your name>"
```

Re-scan just that file (quicker than a full scan):

```powershell
python scripts/demo.py scan --repo-id demo-seeded --files <file of that finding>
```

Show: the finding is gone from the list and appears under **5. Suppressed findings**
(with the reason); the others are tagged **existing**, not new, because memory
recognises them by fingerprint. Developer feedback is how the system learns per
repository.

### 14:30 Part 5: A2A trace (2 min)

```powershell
python scripts/demo.py trace <scan id from part 1>
```

One correlation id across scanner (plan + parallel scan branches), validator, report,
report validator, with the time and tokens of each hop. Then on Azure, the PR from
part 2 across all containers. *Log Analytics query:*

```kusto
ContainerAppConsoleLogs_CL
| where Log_s has '<scan id of the PR, from the report link or the orchestrator log>'
| summarize lines = count() by ContainerAppName_s
```

### 16:30 Part 6: cost and metrics (2.5 min)

Application Insights → Workbooks → **CodeGuardian AI**: scans per day by decision,
average duration, PR block rate, validator rejection rate, LLM cost per scan and tokens
by agent. Then the controls:
- token budget per scan (400,000 tokens ≈ $0.20; a scan that runs out fails closed);
- measured cost: about $0.03-0.05 per full scan of the seeded repo, about $0.005 per PR;
- the Azure budget alert on this deployment's resources.

Close the part with `evaluation/results/phase13/evaluation-sheet.md`: every success
criterion and the 10-PR test set (10/10 correct approve or block).

### 19:00 Close (1 min)

From `docs/design-note.md`: what worked (static evidence first, validation agents,
deterministic gate), what was hard (run-to-run variance, permissions on a shared
subscription), and LangGraph vs Microsoft Agent Framework (LangGraph for the control
flow; MAF track for the PR gate agent and Foundry).

## After the demo

1. Scale the agents back to zero (*Cloud Shell*):
   ```bash
   for a in repo-mcp analysis-mcp github-mcp scanner-agent validator-agent report-agent \
            report-validator-agent pr-gate-agent; do
     az containerapp update -n $a -g Azure --min-replicas 0 -o none; done
   ```
2. Close or merge the demo PRs.
3. `docker compose down` locally.
4. When the project is finished, remove the Azure resources (*Cloud Shell*):
   `RG=Azure SUFFIX=maulic bash infra/destroy.sh`, then purge the Key Vault if you will
   redeploy with the same suffix.
