#!/usr/bin/env bash
# Start (or update) the whole stack on the VM: app + monitoring + Caddy, continuously.
#   First time:  CADDY_DOMAIN=<vm dns name> MY_IP=<your ip> bash infra/vm/start.sh
#   Later:       bash infra/vm/start.sh      (settings are kept in .vm-settings)
# Re-run to deploy new code (git pull + docker compose pull). Containers restart on their own after a
# crash or a VM reboot (restart: unless-stopped; Docker starts at boot).
set -euo pipefail
cd "$(dirname "$0")/../.."
[ -f .env ] || { echo "missing .env: copy it from your PC with scp first"; exit 1; }
until [ -f "$HOME/READY" ]; do echo "waiting for first-boot setup..."; sleep 10; done
if [ -n "${CADDY_DOMAIN:-}" ] && [ -n "${MY_IP:-}" ]; then
  printf 'CADDY_DOMAIN=%s\nMY_IP=%s\n' "$CADDY_DOMAIN" "$MY_IP" > .vm-settings
fi
# shellcheck disable=SC1091
. infra/vm/env.sh   # settings, exports and $DC (shared with the incident drill)
git pull --ff-only || true
# App images come from Docker Hub (maulic16/codeguardian-*, pushed from the dev PC);
# BUILD=1 builds them from this checkout instead.
if [ "${BUILD:-0}" = 1 ]; then
  $DC up -d --build
else
  $DC pull --quiet --ignore-pull-failures
  $DC up -d --no-build
fi
bash monitoring/grafana/create_viewer.sh || echo "reviewer login: not set up (see above)"
$DC ps --format 'table {{.Service}}\t{{.Status}}'
echo
echo "UI:      https://$CADDY_DOMAIN           (from $MY_IP only)"
echo "Grafana: https://$CADDY_DOMAIN/grafana/  (user admin, password GRAFANA_ADMIN_PASSWORD in .env;"
echo "         read-only: user reviewer, password GRAFANA_VIEWER_PASSWORD)"
echo "Webhook: https://$CADDY_DOMAIN/webhooks/github"
