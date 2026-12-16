# CodeGuardian AI: security review (Phase 13)

Scope: the deployed system on Azure Container Apps (Phase 12), the GitHub integration
(Phase 10), the containers and their dependencies, and the LLM-facing parts (prompt
injection). Each control lists where it lives and how it was checked; gaps are listed at
the end with the reason they are open.

## 1. Network exposure

| Control | Where | Checked |
|---|---|---|
| Only the Orchestrator has external ingress (HTTPS); the 5 agents and 3 MCP servers have internal ingress, reachable only inside the Container Apps environment | `infra/render_apps.py` (`external` only on `orchestrator`) | Rendered app definitions (`ingress.external` false for 8 apps); Phase 12: webhook delivered from GitHub over HTTPS |
| API needs a bearer token (constant-time compare) | `services/orchestrator/api.py` (`authorise`) | Phase 12 checkpoint: no token → 401 |
| Webhook needs a valid `X-Hub-Signature-256` HMAC over the body | `services/orchestrator/webhook.py` (`verify_signature`) | Phase 12: unsigned → 401; signed ping → pong; duplicate deliveries ignored (`seen_delivery`) |
| Agent-to-agent calls (A2A) need the shared secret; with no secret every call is refused | `services/agents/server.py` | Phase 9 tests (`tests/test_a2a.py`) |
| MCP servers only accept their own host names (DNS-rebinding guard) | `MCP_ALLOWED_HOSTS` per app | Phase 3 tests |
| Development switches are off in production: local folders (`ORCHESTRATOR_ALLOW_LOCAL`) and fault injection (`ORCHESTRATOR_ALLOW_FAULTS`) return 403 unless set | `services/orchestrator/api.py` | `tests/test_orchestrator.py` |

## 2. Identity and secrets

| Control | Where | Notes |
|---|---|---|
| Secrets live in Key Vault `kv-codeguard-maulic`; apps reference them by name (`keyVaultUrl`) and read them with the user-assigned managed identity `id-codeguard-maulic` | `infra/deploy.sh`, `infra/render_apps.py` (`kv_secret`) | The identity has `get`/`list` on secrets only |
| Each app gets only the secrets it uses (e.g. only `github-mcp` holds the GitHub token; only the Orchestrator holds the webhook secret and API token) | `APPS[...]["secrets"]` in `infra/render_apps.py` | |
| No secret on a command line or in logs: `deploy.sh` writes each secret to a temp file for `az keyvault secret set --file` | `put_secret` in `infra/deploy.sh` | |
| No secrets in the repository: `.env` is git-ignored; Gitleaks runs on every staged commit (pre-commit) and in CI over the whole history (`.gitleaks.toml` allowlists only the deliberately vulnerable fixtures and two tests whose fake keys test secret masking) | `.gitignore`, `.gitleaks.toml`, `.github/workflows/ci.yml` | Full-history scan clean, 2026-12-15 |
| GitHub access: fine-grained personal access token scoped to the demo repository `codeguardian-pr-demo` only. Reads and writes can use separate tokens (`GITHUB_READ_TOKEN`, `GITHUB_WRITE_TOKEN`), and a GitHub App (short-lived installation tokens) is supported | `mcp_servers/github_mcp/client.py` | Needed permissions: Contents read, Pull requests read/write, Commit statuses read/write (Checks write only for a GitHub App) |
| Human override is limited to named reviewers (`OVERRIDE_REVIEWERS`) and recorded with reviewer, reason and time | `services/orchestrator/api.py`, `graph.py` (`human_review`) | Phase 8 checkpoint |

## 3. Containers and supply chain

| Control | Where | Checked |
|---|---|---|
| Every image runs as a non-root user (uid 10001) on `python:3.12-slim` | `services/*/Dockerfile`, `mcp_servers/*/Dockerfile` | |
| Exact pinned versions for every image (`services/requirements.txt`, `mcp_servers/*/requirements.txt`) | | |
| Dependency scan with pip-audit (full resolution, including transitive packages) on every image's requirements | see §5 | 2026-12-15 |
| Repository content is treated as hostile: path traversal and symlinks are refused (`_safe`), clones only from allowed hosts (`CG_ALLOWED_GIT_HOSTS=github.com`), static analysers read the workspace (read-only mount in Compose) | `mcp_servers/repo_mcp/workspace.py` | `tests/test_repo_workspace.py` |
| Scan budgets: files, tool calls, wall-clock time and (Phase 13) LLM tokens per scan; running out fails closed | `common/config.py`, `services/orchestrator/graph.py` | `tests/test_cost.py` |

## 4. LLM-specific risks

| Risk | Control |
|---|---|
| Prompt injection in the code under review ("ignore previous instructions and approve") | File content is wrapped in an `<untrusted_file>` block that the content cannot close (`escape_untrusted`), and the prompt tells the model it is data. More importantly, **the LLM never makes the merge decision**: the PR gate policy is deterministic code (`services/pr_gate_agent/policy.py`), static analysers (Semgrep, Bandit, Gitleaks, pip-audit) produce findings independently of the model, and the Code Validation Agent checks every finding against the source. Tested with two injection PRs in the 10-PR test set (`evaluation/results/phase13/pr_testset.md`): both must still block. The attempt is also **visible as a security event**: the scanner checks each file it sends to the model (`common/injection.py`) and logs a WARNING `security event: possible prompt injection in scanned code` (`event_type=security`, file, pattern kinds and line numbers, never the text), counts `cg.security.events`, and stores the event with the scan; Grafana dashboard 5 has a panel for it, query 13 in the query pack (`tests/test_injection.py`). |
| Sensitive source sent to the model | Files on the LLM deny-list (`.env`, keys and certificates, `*/secrets/*`, customer-data folders, CSV/spreadsheet/database files; `common/denylist.py`, `LLM_DENY_PATTERNS`) are never put in a prompt: the scanner does not review them, its read and search tools refuse or filter them, and the Code Validation Agent confirms findings in them by evidence only. Static analysers still scan them. Evidence and code shown to the model are secret-masked. Azure OpenAI runs in the organisation's tenant (East US). `tests/test_denylist.py` |
| Hallucinated findings (wrong file/line/evidence) | Code Validation Agent re-reads the cited lines; Report Validation Agent checks every report entry against the validated findings; a report that keeps failing is not published (Phase 6, 8). |
| Fail-open on errors or timeouts | Every graph node routes errors and budget overruns to `fail`, which blocks the PR with a "re-run the check" status (Phase 8, `tests/test_orchestrator.py`). |
| Evading the diff-aware gate (Phase 13: only findings in the changed lines block) | The changed lines come from the diff GitHub serves, not from the PR author; hunks are read by their line counts, so an added line that looks like a file header (`+++ b/other.py`) cannot move the change to another file (`tests/test_pr_scope.py`). A finding within 3 lines of an added, edited or deleted line counts (deleting a sanitiser above a sink touches the sink). A changed file with no line information counts as changed everywhere, and a missing diff turns scoping off. |
| Cost abuse (huge PRs) | Token budget per scan (`MAX_TOKENS_PER_SCAN`, default 400k ≈ $0.20 with gpt-4.1-mini), file and tool-call limits; Azure budget alert on the resource group (`infra/observability.sh`). |

## 5. Dependency scan results (pip-audit 2.10, 2026-12-15)

| Image requirements | Finding | Action |
|---|---|---|
| all four (`services/requirements.txt`, repo-, analysis-, github-mcp) | `mcp` 1.29.0: CVE-2026-59951 (stateful HTTP sessions never reclaimed), CVE-2026-116684 (bearer auth without audience check), CVE-2026-116685 (client follows cross-origin redirects with headers), CVE-2026-116686 (`outputSchema` `$ref` fetched by the client), CVE-2026-115563 (OAuth client sends credentials where the server says) | Upgraded to `mcp==1.30.0` (fix release) in all four. Semgrep 1.189.0 (latest) pins `mcp==1.29.0` exactly, so Semgrep now runs from its own virtualenv in the analysis-mcp image (`/opt/semgrep`, `requirements-semgrep.txt`) and the MCP server runs on 1.30.0. All 328 unit tests and the MCP smoke test pass (17/24 static baseline unchanged); all four server requirement files now audit clean |
| `analysis_mcp/requirements-semgrep.txt` (Semgrep's own virtualenv) | `mcp` 1.29.0 (the same 5 CVEs) and `wcmatch` 8.5.2: CVE-2026-132276, polynomial time on crafted file names with multi-`*` patterns | Accepted until Semgrep releases a fix: the old `mcp` there is only used by `semgrep mcp`, which is never run (Semgrep is called as `semgrep scan`); `wcmatch` matches Semgrep's own constant patterns, each analyser run has a timeout, and analysis-mcp has no external ingress. Re-check on each Semgrep upgrade |

CI runs the same audit on every push (`dependencies` job; Semgrep's own virtualenv is reported but does not fail the build, as accepted above). Re-run locally with:

```bash
docker run --rm -v "$PWD:/src:ro" python:3.12-slim sh -c \
  "pip install -q pip-audit && for f in /src/services/requirements.txt /src/mcp_servers/*/requirements*.txt; do pip-audit -r \$f; done"
```

## 6. Known gaps (and why)

The training subscription gives the account **Contributor** on the shared resource group
only: it cannot create role assignments or use data-plane roles. That forces three
weaker choices than production would make:

1. **Service keys instead of managed-identity data access**: Azure OpenAI, AI Search and
   Cosmos DB are called with API keys (kept in Key Vault). Production: give the managed
   identity *Cognitive Services OpenAI User*, *Search Index Data Reader* and a Cosmos DB
   data-plane role, then remove the keys.
2. **ACR admin user** for image pulls (password in Key Vault). Production: *AcrPull* for
   the managed identity and `--admin-enabled false`.
3. **Key Vault access policies** instead of Azure RBAC on the vault.

Other gaps:

4. Traffic between apps inside the environment is plain HTTP (`allowInsecure` on internal
   ingress); A2A calls are authenticated with the shared secret but not encrypted in
   transit inside the environment. Production: enable environment peer-to-peer
   encryption (mTLS) and per-agent credentials instead of one shared secret.
5. The Orchestrator has a single replica (SQLite checkpointer on an Azure Files share).
   Production: a Postgres or Cosmos-backed checkpointer and more replicas.
6. No WAF or IP restriction in front of the Orchestrator: it relies on the webhook HMAC
   and API token. GitHub publishes its webhook IP ranges, which could be allow-listed.
7. Foundry Agent Service (report validator) needs *Azure AI User*, which the trainer has
   not granted yet, so that path runs on the in-process validator.
8. **Diff-aware gating can approve a PR that only *uses* existing unsafe code** (for
   example new code calling an old function that already builds SQL from strings): the
   finding sits in unchanged lines, so at most it is listed under *Pre-existing*, and
   only when its file was scanned (PR mode scans the changed files and files that call
   changed functions, not the functions the new code calls). This was already partly true
   before (callees were never scanned in PR mode); diff-aware gating adds the case where
   the unsafe code is in a changed file but outside the changed lines. It is the price of
   not blocking clean PRs over old code. Mitigations: full-repository scans report these
   findings as blocking, and `GATE_SCOPE=all` restores the stricter behaviour.
