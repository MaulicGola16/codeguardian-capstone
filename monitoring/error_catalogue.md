# CodeGuardian AI: error catalogue

Every failure carries one of these codes (`common/errors.py`; project document v1.1,
section 7.9) in its log line (`error_code`), its span (`cg.error_code`), the metric
`cg.errors.total{code}`, and the run record in Cosmos DB (`error_code`, `failed_step`).

| Code | Meaning | Likely cause | Retry? | Action |
|---|---|---|---|---|
| `LLM_RATE_LIMIT` | Azure OpenAI answered 429 | Too many parallel calls for the deployment's quota | Yes, with backoff (client) | Lower `LLM_CONCURRENCY` / `SCAN_GROUPS`; raise capacity |
| `LLM_TIMEOUT` | Model did not answer in time | Overloaded model, very long prompt | Yes | Check model latency; reduce `MAX_TOKENS_PER_FILE` |
| `LLM_CONTENT_FILTER` | Content filter blocked the request | Code text resembling harmful content | No | Accept; the file is reviewed by static tools only |
| `LLM_ERROR` | Other model failure | Malformed response, API error | Once | Check the trace's `llm.call` span |
| `TOOL_TIMEOUT` | An MCP tool call timed out | Analyser slow on a big repository; MCP server busy | Once or twice | Check `analysis-mcp` CPU; raise `CG_TOOL_TIMEOUT` |
| `TOOL_ERROR` | An MCP tool failed | MCP server down or crashed; bad arguments | Once | `docker compose ps`; restart the MCP server |
| `A2A_UNREACHABLE` | An agent did not answer | Agent container down or restarting | Yes (once), then fail closed | Start the agent; re-run the scan |
| `A2A_AUTH` | An agent refused the call's token | `A2A_SHARED_SECRET` differs between services | No | Same secret everywhere; recreate containers |
| `GITHUB_API_ERROR` | GitHub call failed | Token permissions, rate limit, PR closed | Yes for 5xx / rate limits | Check the token's scope and the PR |
| `WEBHOOK_BAD_SIGNATURE` | Webhook signature did not verify | Wrong secret, or a forged request | No | Compare secrets; rotate if forged |
| `VALIDATION_FAILED` | Report failed validation after the rebuild | A report defect the rebuild could not fix | Rebuild once (built in) | Inspect `report_defects` in the scan status |
| `SCAN_TIMEOUT` | The scan ran past its time budget | Slow model or tools; `SCAN_TIMEOUT_SECONDS` too low | No, fail closed | Find the slow step in the trace; adjust the budget |
| `BUDGET_EXCEEDED` | Token or tool-call budget used up | Very large repository; a loop | No, fail closed | Lower file limits; look for loops |
| `CONFIG_ERROR` | Missing or wrong setting | Wrong deployment name, missing endpoint or secret | No | Fix `.env`; `docker compose up -d` |
| `INTERNAL_ERROR` | Anything not classified | A bug | No | Open the trace and the exception in the logs |

Where to see them: Grafana dashboard *5. Errors and Logs*; `GET /scans/{id}` (`errors`,
and the run record's `error_code`); the demo UI's scan page (*Errors* card).
