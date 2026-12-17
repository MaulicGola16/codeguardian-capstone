# Incident drill report

Run 2026-12-17 05:44 UTC against `https://codeguard-maulic.westus.cloudapp.azure.com` (the Azure VM, faults injected over SSH). Detection time: from injecting the fault to Prometheus reporting the alert as firing (rule evaluation every 15 s plus each rule's `for` window). Target: 5 minutes or less (SLO, 7.8).

| # | Fault | Alert | Injected (UTC) | Detected after | Resolved after | Recovery |
|---|---|---|---|---|---|---|
| 1 | Stop the analysis-mcp container | ServiceDown | 05:19:28 | 157 s | 32 s | `docker compose start analysis-mcp`; re-run affected checks |
| 2 | Wrong Azure OpenAI deployment name in one agent | LLMErrors | 05:22:41 | not valid in this run: a second drill run reset the scanner meanwhile; to repeat | - | Correct `CHAT_DEPLOYMENT`; `docker compose up -d scanner-agent` |
| 3 | Send 10 webhooks with a wrong signature | WebhookBadSignatures | 05:32:52 | 14 s | 584 s | None needed: requests rejected (401); no scan started |
| 4 | Lower the per-scan time budget so scans time out | ScansFailing, GateFailClosedSpike | 05:42:50 | 87 s | - | Restore `SCAN_TIMEOUT_SECONDS`; `docker compose up -d orchestrator` |

## Evidence

- **1.** `{"scan": "scan-6a6048b528ff", "scan_status": "failed", "errors": ["prepare_repo: [INTERNAL_ERROR] AgentCallError: scanner-agent.plan_scan task fb1f54bb-75df-4dda-9f82-cf92c91e2b8d ended TASK_STATE_FAILED: {\"error\": \"[INTERNAL_ERROR] ExceptionGroup: unhandled errors in a TaskGroup (1 sub-exception)\"}"]}`
- **2.** `{"scans": [{"scan": "scan-7d79e88857cb", "status": "completed", "errors": ["shop/db.py: OpenAIModelNotFoundError: Error code: 404 - The API deployment for this resource does not exist. If you created the deployment within the last 5 minutes, please wait a moment and try again."]}, {"scan": "scan-b07e74ca5f3c", "status": "completed", "errors": []}]}`
- **3.** `{"responses": [401]}`
- **4.** `{"scans": [{"scan": "scan-350f17c24684", "status": "failed", "decision": "block"}, {"scan": "scan-0e607f96be08", "status": "failed", "decision": "block"}, {"scan": "scan-1b7d04e79ce7", "status": "failed", "decision": "block"}, {"scan": "scan-8f3e783c9677", "status": "failed", "decision": "block"}], "gate_fail_closed_alert_after": "88 s"}`

Attach: the alert (UI → Alerts, or Alertmanager), the Grafana panel (dashboard 1 or 5) and the trace of an affected scan (dashboard 5, search by scan id).
