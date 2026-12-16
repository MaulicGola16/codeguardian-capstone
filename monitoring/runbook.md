# CodeGuardian AI: runbook

One entry per alert (alert rules: `monitoring/prometheus/rules/codeguardian.yml`; project
document v1.1, sections 7.7 and 7.11). Written so that someone who has not seen the
system can follow it.

**Where to look.** Grafana (`http://localhost:3000`, or `https://<vm>/grafana/` on the
VM), folder *CodeGuardian AI*: 1 Platform Health, 2 Agent Performance, 3 LLM Usage and
Cost, 4 PR Gate and Quality, 5 Errors and Logs. Alerts also appear in the demo UI
(*Alerts*) and in Alertmanager (`:9093`). Every log line and trace carries the scan id;
dashboard 5 searches by it.

**Common commands** (on the VM: `cd ~/codeguardian-capstone`; locally: the project folder).

```bash
DC="docker compose -f docker-compose.yml -f docker-compose.monitoring.yml"
$DC ps                                  # state of every container
$DC logs --tail 100 <service>           # recent logs of one service
$DC restart <service>                   # restart one service
$DC up -d                               # start anything that is stopped
curl -s localhost:8000/ready            # orchestrator dependencies
```

Severities: **Sev 1** service down (act now), **Sev 2** users affected (act within the
hour), **Sev 3** degradation or cost (act today).

---

## High failure rate
*Sev 2 · more than 5% of requests to a service fail for 5 minutes.*

- **Confirm:** dashboard 1, *Failure rate per service* and *Status codes by service*;
  dashboard 5, *Recent ERROR logs* for that service.
- **Mitigate:** if it started after a deploy, roll back
  (`git checkout <previous commit> && $DC up -d --build <service>`). Otherwise restart
  the failing service and check its `/ready`.
- **Escalate to:** service owner.

## Scan duration degraded
*Sev 3 · p95 scan duration above 5 minutes for 15 minutes.*

- **Confirm:** dashboard 2, *Slowest steps*; dashboard 3, *Model latency*. Open a slow
  scan's trace (dashboard 5, search by scan id) and find the longest span.
- **Mitigate:** model slow → reduce `LLM_CONCURRENCY` / `SCAN_GROUPS`, check Azure OpenAI
  quota; analysers slow → check `analysis-mcp` CPU on dashboard 1; large repository →
  lower `MAX_LLM_FILES`.
- **Escalate to:** platform owner.

## Scans failing
*Sev 2 · more than 3 failed or timed-out scans in 30 minutes.*

- **Confirm:** dashboard 5, *Errors by code* and *Failed scans*; open one failed scan's
  trace. The error code says which dependency (see `error_catalogue.md`).
- **Mitigate:** fix that dependency (start the stopped container, correct the setting),
  then re-run the affected scans or PR checks.
- **Escalate to:** service owner.

## Container instability
*Sev 2 · a container restarted more than 3 times in 15 minutes.*

- **Confirm:** dashboard 1, *Restarts per container* and *Memory per container*;
  `$DC logs --tail 200 <service>` for the crash reason.
- **Mitigate:** out of memory → give the VM more RAM or lower concurrency; bad
  configuration → fix `.env` and `$DC up -d <service>`; crash after deploy → roll back.
- **Escalate to:** service owner.

## Service down
*Sev 1 · a service's `/health` probe fails for 2 minutes, or it stopped exposing metrics.*

- **Confirm:** dashboard 1, *Availability probes*; `$DC ps` shows the container stopped,
  restarting or unhealthy.
- **Mitigate:** `$DC up -d <service>` (or `$DC restart <service>`); then re-run any PR
  check that failed closed meanwhile.
- **Escalate to:** service owner; if the whole VM is down, platform owner (start the VM in
  the Azure portal; containers come back on their own: `restart: unless-stopped`).

## LLM throttling
*Sev 3 · more than 10% of model calls answered 429 for 10 minutes.*

- **Confirm:** dashboard 3, *429 and timeout rate* by deployment; Azure portal, the
  Azure OpenAI deployment's quota.
- **Mitigate:** lower `LLM_CONCURRENCY` and `SCAN_GROUPS`, raise the deployment's
  capacity, or spread scans out. Retries with backoff already run inside the client.
- **Escalate to:** platform owner.

## LLM errors
*Sev 3 · model calls failing with the same error code.*

- **Confirm:** dashboard 3, *LLM errors*; dashboard 5, logs with `error_code` `CONFIG_ERROR`
  or `LLM_ERROR`. A wrong deployment name gives `CONFIG_ERROR` (NotFound).
- **Mitigate:** correct `CHAT_DEPLOYMENT` / `AOAI_ENDPOINT` / key in `.env`,
  `$DC up -d` (recreates the agents).
- **Escalate to:** platform owner.

## Token budget exceeded
*Sev 3 · more than 2M tokens in a day, or a scan above the 400k per-scan budget.*

- **Confirm:** dashboard 3, *Tokens by agent* and *Tokens per scan*; which repository
  (dashboard 4, *Top vulnerable files* / scans list in the UI).
- **Mitigate:** lower `MAX_LLM_FILES` or `MAX_TOKENS_PER_FILE`; look for a loop (many tool
  rounds in one trace); scans over budget already fail closed.
- **Escalate to:** tech lead.

## Webhook anomaly
*Sev 2 · more than 5 webhook deliveries with a bad signature in 10 minutes.*

- **Confirm:** dashboard 4, *Webhook deliveries by outcome*; GitHub repository →
  Settings → Webhooks → Recent Deliveries (do the times match?).
- **Mitigate:** if the deliveries are not from GitHub: no fix needed (they were rejected),
  consider rotating `WEBHOOK_SECRET`. If GitHub's own deliveries fail: the secret in GitHub
  and in `.env` differ; set the same value in both.
- **Escalate to:** security contact.

## Gate fail-closed spike
*Sev 2 · more than 2 PRs failed closed in 30 minutes.*

- **Confirm:** dashboard 5, *Failed scans* and their error codes.
- **Mitigate:** fix the failing dependency, then re-run the PR checks (push an empty
  commit, or re-deliver the webhook from GitHub's Recent Deliveries).
- **Escalate to:** service owner.

## Exception spike
*Sev 3 · errors more than 3x the 24-hour baseline.*

- **Confirm:** dashboard 5, *Errors over time by code* and *Top error codes in logs*.
- **Mitigate:** depends on the code (`error_catalogue.md`).
- **Escalate to:** service owner.

## Cost budget
*Sev 3 · estimated LLM cost this month above 80% of 20 USD.* (The Azure budget alert on the
resource group covers the VM and other Azure costs.)

- **Confirm:** dashboard 3, *Monthly LLM cost vs budget*, *Cost per scan*.
- **Mitigate:** as for *Token budget exceeded*; stop the VM when not in use.
- **Escalate to:** tech lead.

## VM resources
*Sev 2 · less than 10% disk left on the VM.*

- **Confirm:** dashboard 1, *VM disk used*.
- **Mitigate:** `docker system prune -f` (old images), `docker volume ls`; shorten
  Prometheus/Loki retention if needed.
- **Escalate to:** platform owner.
