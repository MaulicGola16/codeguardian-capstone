# Phase 9 checkpoint: A2A between separate services

Services: analysis-mcp running, github-mcp running, orchestrator running, pr-gate-agent running, repo-mcp running, report-agent running, report-validator-agent running, scanner-agent running, validator-agent running

## 1. One scan request across all agents (A2A only)

`POST /scans` → `scan-5c440775a35f`: status **completed**, 20 findings, report approved.

Orchestrator trace (every hop is an A2A task):

| # | Agent | Skill | A2A task id | ms | attempts |
|---|---|---|---|---|---|
| 1 | scanner-agent | plan_scan | `a4c8cf6b-23ac-4df6-ae95-ac7773b4d4db` | 13941 | 1 |
| 2 | scanner-agent | scan_files | `1506a9a8-a5fc-4bf7-8cf3-90114b1c8143` | 20937 | 1 |
| 3 | scanner-agent | scan_files | `07d26d57-8273-4985-9cc5-d43f2580fed0` | 25061 | 1 |
| 4 | scanner-agent | scan_files | `47943380-7909-4999-a90c-2339afd24d53` | 23274 | 1 |
| 5 | validator-agent | validate_findings | `34bb2e21-9527-4ed2-814c-ea29fde779e5` | 20796 | 1 |
| 6 | report-agent | build_report | `4a1b0fc3-617e-4ddf-a060-2842383936c6` | 58 | 1 |
| 7 | report-validator-agent | validate_report | `c0e8eecd-6e78-452f-9d16-fa6951287c71` | 2792 | 1 |

Log lines with correlation id `scan-5c440775a35f` across services: 99; completed A2A tasks seen in agent logs: {'report-agent': 1, 'scanner-agent': 4, 'validator-agent': 1, 'report-validator-agent': 1}.

## 2. report-validator-agent stopped

`scan-31cb9caa8f7c`: status **failed**, decision **block**.

- attempt 1: report-validator-agent.validate_report → A2AClientError: Network communication error: [Errno -2] Name or service not known
- attempt 2: report-validator-agent.validate_report → AgentCardResolutionError: Network communication error fetching agent card from http://report-validator-agent:8000/.well-known/agent-card.json: [Errno -2] Name or service not known

Errors: validate_report: AgentCallError: report-validator-agent.validate_report unreachable after 2 attempt(s): AgentCardResolutionError: Network communication error fetching agent card from http://report-validator-agent:8000/.well-known/agent-card.json: [Errno -2] Name or service not known

## Checks

- PASS: scan completes
- PASS: all hops are A2A calls
- PASS: path Orchestrator -> Scanner -> Validator -> Report -> Report Validator
- PASS: every agent logged its tasks with the same correlation id
- PASS: agent down: call retried once
- PASS: agent down: workflow fails closed (block)
