#!/bin/sh
# Render alertmanager.yml from the environment, then start Alertmanager.
# Always: alerts go to the orchestrator (POST /alerts/webhook), shown in the demo UI.
# Optional: e-mail (ALERT_EMAIL_TO + ALERT_SMTP_*), Microsoft Teams (TEAMS_WEBHOOK_URL) and
# Slack (SLACK_WEBHOOK_URL, an Incoming Webhook; message format in slack.tmpl).
# Secrets are written to files under /tmp, never into the rendered config or the logs.
set -eu
umask 077
cfg=/tmp/alertmanager.yml
printf '%s' "${ALERT_WEBHOOK_TOKEN:-}" > /tmp/webhook_token

{
  echo "global:"
  echo "  resolve_timeout: 5m"
  if [ -n "${ALERT_EMAIL_TO:-}" ]; then
    printf '%s' "${ALERT_SMTP_PASSWORD:-}" > /tmp/smtp_password
    echo "  smtp_smarthost: '${ALERT_SMTP_HOST:-smtp.office365.com:587}'"
    echo "  smtp_from: '${ALERT_EMAIL_FROM:-$ALERT_EMAIL_TO}'"
    echo "  smtp_auth_username: '${ALERT_SMTP_USER:-$ALERT_EMAIL_TO}'"
    echo "  smtp_auth_password_file: /tmp/smtp_password"
    echo "  smtp_require_tls: true"
  fi
  cat <<'YAML'
templates:
  - /etc/alertmanager/*.tmpl
route:
  receiver: codeguardian
  group_by: [alertname, service]
  group_wait: 30s
  group_interval: 2m
  repeat_interval: 4h
receivers:
  - name: codeguardian
    webhook_configs:
      - url: http://orchestrator:8000/alerts/webhook
        send_resolved: true
        http_config:
          authorization:
            credentials_file: /tmp/webhook_token
YAML
  if [ -n "${ALERT_EMAIL_TO:-}" ]; then
    echo "    email_configs:"
    echo "      - to: '${ALERT_EMAIL_TO}'"
    echo "        send_resolved: true"
  fi
  if [ -n "${TEAMS_WEBHOOK_URL:-}" ]; then
    printf '%s' "${TEAMS_WEBHOOK_URL}" > /tmp/teams_url
    echo "    msteams_configs:"
    echo "      - webhook_url_file: /tmp/teams_url"
    echo "        send_resolved: true"
  fi
  if [ -n "${SLACK_WEBHOOK_URL:-}" ]; then
    printf '%s' "${SLACK_WEBHOOK_URL}" > /tmp/slack_url
    grafana="${GRAFANA_PUBLIC_URL:-http://localhost:3000/}"; grafana="${grafana%/}"
    echo "    slack_configs:"
    echo "      - api_url_file: /tmp/slack_url"
    echo "        send_resolved: true"
    echo "        username: CodeGuardian"
    echo "        icon_emoji: ':shield:'"
    echo '        color: '"'"'{{ template "cg.slack.color" . }}'"'"
    echo '        title: '"'"'{{ template "cg.slack.title" . }}'"'"
    echo "        title_link: '${grafana}/d/cg-errors'"
    echo '        text: '"'"'{{ template "cg.slack.text" . }}'"'"
    echo "        actions:"
    echo "          - type: button"
    echo "            text: 'Errors dashboard'"
    echo "            url: '${grafana}/d/cg-errors'"
    echo "          - type: button"
    echo "            text: 'Platform health'"
    echo "            url: '${grafana}/d/cg-platform'"
  fi
} > "$cfg"

echo "alertmanager: receivers: orchestrator$( [ -n "${ALERT_EMAIL_TO:-}" ] && echo ', e-mail')$( [ -n "${TEAMS_WEBHOOK_URL:-}" ] && echo ', teams')$( [ -n "${SLACK_WEBHOOK_URL:-}" ] && echo ', slack')"
exec /bin/alertmanager --config.file="$cfg" --storage.path=/alertmanager
