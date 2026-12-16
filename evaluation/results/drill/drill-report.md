# Incident drill report

Run 2026-12-16 12:35 UTC (scenarios 3 and 4; scenario 1 from the first run the same day; scenario 2 pending a valid Azure OpenAI key) against `http://127.0.0.1:8000`. Detection time: from injecting the fault to Prometheus reporting the alert as firing (rule evaluation every 15 s plus each rule's `for` window). Target: 5 minutes or less (SLO, 7.8).

| # | Fault | Alert | Injected (UTC) | Detected after | Resolved after | Recovery |
|---|---|---|---|---|---|---|
| 1 | Stop the analysis-mcp container (earlier run, 12:0x UTC) | ServiceDown | - | 147 s | - | `docker compose start analysis-mcp`; re-run affected checks |
| 3 | Send 10 webhooks with a wrong signature | WebhookBadSignatures | 12:23:22 | 20 s | 586 s | None needed: requests rejected (401); no scan started |
| 4 | Lower the per-scan time budget so scans time out | ScansFailing, GateFailClosedSpike | 12:33:28 | 90 s (both) | - | Restore `SCAN_TIMEOUT_SECONDS`; `docker compose up -d orchestrator` |

## Evidence

- **3.** `{"responses": [401]}`
- **4.** `{"scans": [{"scan": "scan-48e98d5fbd5c", "status": "failed", "decision": "block"}, {"scan": "scan-a611d1d131bf", "status": "failed", "decision": "block"}, {"scan": "scan-f5313e74899e", "status": "failed", "decision": "block"}, {"scan": "scan-5f7f82925d76", "status": "failed", "decision": "block"}]}`

Attach: the alert (UI → Alerts, or Alertmanager), the Grafana panel (dashboard 1 or 5) and the trace of an affected scan (dashboard 5, search by scan id).
