# Phase 12 checkpoint: deployed on Azure Container Apps

Deployed with `infra/deploy.sh` (run in Azure Cloud Shell, region East US, suffix `maulic`):
registry `acrcodeguardmaulic` (9 images built with ACR Tasks, tag `b31eee61259c`),
Log Analytics `law-codeguard-maulic`, environment `cae-codeguard-maulic`, storage
`stcodeguardmaulic` (shares `work`, `state`), identity `id-codeguard-maulic`, Key Vault
`kv-codeguard-maulic` (8 secrets, access policies) and 9 Container Apps.

Orchestrator: `https://orchestrator.purplemoss-859806e3.eastus.azurecontainerapps.io`
(external ingress); agents and MCP servers have internal ingress only.

## Checks over HTTPS

| Check | Result |
|---|---|
| `GET /health` | `{"status":"ok"}` |
| API without token | 401 |
| API with token (from Key Vault) | 404 for an unknown scan |
| Webhook without signature | 401 |
| Webhook signed with the Key Vault secret (`ping`) | `{"status":"pong"}` |

## End to end: a real pull request through the deployed system

[PR #3](https://github.com/MaulicGola16/codeguardian-pr-demo/pull/3) "Add customer backup
export" adds `subprocess.run(f"...{filename}...", shell=True)`. GitHub delivered the
`pull_request` event to `/webhooks/github` on Azure; the run
`pr-MaulicGola16-codeguardian-pr-demo-3-cca182ad087f` went through every agent over A2A:

| Hop | ms |
|---|---|
| scanner-agent.plan_scan | 86,369 |
| scanner-agent.scan_files | 8,882 |
| validator-agent.validate_findings | 38,097 |
| report-agent.build_report | 47,216 |
| report-validator-agent.validate_report | 42,757 |
| pr-gate-agent.decide_pr | 31,568 |
| pr-gate-agent.publish_result | 1,953 |

Most of the time is cold starts: the agents scale to zero when idle (report-agent does
milliseconds of work). Result: 1 candidate, 1 validated, report approved, decision
**block** (critical CWE-78 at `shop/admin.py:9`). On GitHub: commit status
`CodeGuardian AI` **failure** "block: 1 critical" and the review comment listing the
finding with a link to the report; branch protection keeps the PR unmergeable. The run
then waits at `human_review` for an optional authorised override.

## Logs in Log Analytics

Query in workspace `law-codeguard-maulic` (run in Cloud Shell):

```kusto
ContainerAppConsoleLogs_CL
| where Log_s has 'pr-MaulicGola16-codeguardian-pr-demo-3'
| summarize lines=count() by ContainerAppName_s
```

| Container app | Log lines for this scan id |
|---|---|
| orchestrator | 17 |
| scanner-agent | 9 |
| validator-agent | 5 |
| report-agent | 2 |
| report-validator-agent | 2 |
| pr-gate-agent | 4 |

One correlation id traces the run across all six services.

## Checks

- PASS: a new PR in GitHub triggers the deployed system (real webhook delivery)
- PASS: the result appears on the PR (commit status failure, review with the finding)
- PASS: logs for the run are visible in Log Analytics in every service
