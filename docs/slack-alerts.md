# Slack alerts

Alertmanager posts every CodeGuardian alert to a Slack channel when `SLACK_WEBHOOK_URL` is
set: a red (sev1) or amber (sev2/sev3) message when it fires, and a green one when it resolves.
Each message has the summary, service, severity, start time, a runbook link and buttons to
the Errors and Platform Health dashboards. Format: `monitoring/alertmanager/slack.tmpl`;
receiver: `monitoring/alertmanager/entrypoint.sh`. The URL is written to a file inside the
container, never into the rendered config or the logs.

## 1. Create the Slack app (about 3 minutes)

1. Have a Slack workspace where you may add apps. If you have none, create a free one at
   https://slack.com/get-started.
2. Create a channel for alerts, for example `#codeguardian-alerts`.
3. Open https://api.slack.com/apps and sign in. Click **Create New App** → **From scratch**.
4. App name `CodeGuardian Alerts`; pick your workspace; **Create App**.
5. Optional: **Basic Information** → **Display Information**: add an icon and a short
   description ("Alerts from CodeGuardian AI monitoring").
6. Left menu **Incoming Webhooks** → switch **Activate Incoming Webhooks** to **On**.
7. At the bottom click **Add New Webhook** (older UI: *Add New Webhook to Workspace*), choose
   `#codeguardian-alerts`, click **Allow**.
8. Copy the **Webhook URL** (`https://hooks.slack.com/services/T.../B.../...`). It is a
   secret: anyone with it can post to the channel. Do not paste it in chat or commit it.

## 2. Connect it

1. Put it in `.env` (git-ignored): `SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...`
2. Restart Alertmanager:

   ```powershell
   docker compose -f docker-compose.yml -f docker-compose.monitoring.yml -f docker-compose.elk.yml up -d --force-recreate alertmanager
   ```

   On the VM: `. infra/vm/env.sh && $DC up -d --force-recreate alertmanager`.
3. Check: `docker logs codeguardian-alertmanager-1` prints
   `alertmanager: receivers: orchestrator, slack`.

## 3. Test it

Send a test alert that ends after 2 minutes (a FIRING message within about 30 s, then
RESOLVED):

```powershell
docker exec codeguardian-alertmanager-1 sh -c 'amtool --alertmanager.url=http://localhost:9093 alert add alertname=SlackTest severity=sev3 service=orchestrator "summary=\"Test alert from CodeGuardian\"" "runbook=\"monitoring/runbook.md\"" --end=$(date -u -d @$(( $(date +%s) + 120 )) +%Y-%m-%dT%H:%M:%SZ)'
```

Real alerts arrive the same way, for example ErrorSpike, or ServiceDown during the live fault
(`docker compose stop analysis-mcp`, then `start` it again to see RESOLVED).

## Demo line

"Alert rules live in Prometheus. Alertmanager groups them and routes them to Slack (and to our
app's Alerts page, e-mail or Teams). On-call sees severity, the affected service and a runbook
link, opens the dashboard from the button, and gets a green message when it recovers."
