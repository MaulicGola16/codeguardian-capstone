# Phase 11 checkpoint

## 11A Report Validation Agent on Foundry Agent Service — blocked on an Azure role

Built and tested (with a fake Foundry client):

- `services/foundry/report_validator.py`: the `report-validator` prompt agent (Phase 6B
  checklist as instructions, JSON output schema, repo-mcp as an MCP tool when
  `REPO_MCP_PUBLIC_URL` is set) and `FoundryReportValidator`, which runs the mechanical
  checks in Python and asks the Foundry agent for the judgement checks. No verdict from
  the agent means no approval (fail closed).
- `REPORT_VALIDATOR_BACKEND=foundry` makes `report-validator-agent` (and so the
  Orchestrator) use it instead of the local Phase 6 agent.
- `python -m services.foundry check | create | test`: access check, create the agent,
  and the good-versus-corrupted report test from the guide.

Live status (2026-12-14): the Foundry project `Azure-proj` on `Foundry-LLMD` is reachable,
but `python -m services.foundry check` fails with *Identity does not have permissions for
Microsoft.CognitiveServices/accounts/AIServices/agents/read*. The account
`user-26@jeevaswaruparclahantechnolo.onmicrosoft.com` has only **Contributor** on the
resource group; Foundry Agent Service accepts Microsoft Entra ID only (no API keys).

To finish 11A once the trainer grants **Azure AI User** on `Foundry-LLMD` (or the project):

```powershell
az login
python -m services.foundry check
python -m services.foundry create
python -m services.foundry test      # good report approved, corrupted report rejected
# then set REPORT_VALIDATOR_BACKEND=foundry and run a scan through the Orchestrator
```

Tracing: connect Application Insights to the project in the Foundry portal; agent runs
then appear under Tracing. The repo-mcp tool needs a public URL, which Phase 12 provides.

## 11B Microsoft Agent Framework — done

Live on the seeded repository (gpt-4.1-mini), same agent skills as LangGraph:

| Workflow | Time | Found | False positives | Decision | Result file |
|---|---|---|---|---|---|
| Sequential: scan → validate → gate | 130 s | 20/24 | 1 | block | `maf_workflow_sequential.json` |
| Concurrent: security ∥ quality → merge → validate → gate | 78 s | 21/24 | 0 | block | `maf_workflow_concurrent.json` |

MAF PR Gate agent (`services/maf/pr_gate.py`): policy tool with inputs bound in code plus
the github-mcp publishing tools. Dry run (GitHub calls recorded, not sent) three times:
decision **block** every time, `apply_gate_policy`, `create_commit_status` and
`submit_review` called successfully every time (`maf_pr_gate_dry-run.json`). Code checks
the decision against the policy and that every planned call succeeded.

Comparison document: [`docs/maf-vs-langgraph.md`](../../../docs/maf-vs-langgraph.md).
