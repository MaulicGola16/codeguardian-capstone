# Incident drill report

Run 2026-12-18 07:40 UTC against `http://127.0.0.1:8000`. Detection time: from injecting the fault to Prometheus reporting the alert as firing (rule evaluation every 15 s plus each rule's `for` window). Target: 5 minutes or less (SLO, 7.8).

| # | Fault | Alert | Injected (UTC) | Detected after | Resolved after | Recovery |
|---|---|---|---|---|---|---|
| 2 | Wrong Azure OpenAI deployment name in one agent | LLMErrors | 07:26:30 | 155 s | 510 s | Correct `CHAT_DEPLOYMENT`; `docker compose up -d scanner-agent` |
| 4 | Lower the per-scan time budget so scans time out | ScansFailing, GateFailClosedSpike | 07:38:11 | 131 s | - | Restore `SCAN_TIMEOUT_SECONDS`; `docker compose up -d orchestrator` |

## Evidence

- **2.** `{"scans": [{"scan": "scan-44b04d90e25b", "status": "completed", "errors": ["shop/db.py: OpenAIModelNotFoundError: Error code: 404 - The API deployment for this resource does not exist. If you created the deployment within the last 5 minutes, please wait a moment and try again."]}, {"scan": "scan-55099a700ce3", "status": "completed", "errors": ["shop/db.py: OpenAIModelNotFoundError: Error code: 404 - The API deployment for this resource does not exist. If you created the deployment within the last 5 minutes, please wait a moment and try again."]}, {"scan": "scan-a2abeba4484d", "status": "comple`
- **4.** `{"scans": [{"scan": "scan-ef6901a3068e", "status": "failed", "decision": "block"}, {"scan": "scan-2ed5141f5f9f", "status": "failed", "decision": "block"}, {"scan": "scan-ef69e60f664a", "status": "failed", "decision": "block"}, {"scan": "scan-01db60fb88f7", "status": "failed", "decision": "block"}], "gate_fail_closed_alert_after": "did not fire"}`

Attach: the alert (UI → Alerts, or Alertmanager), the Grafana panel (dashboard 1 or 5) and the trace of an affected scan (dashboard 5, search by scan id).
