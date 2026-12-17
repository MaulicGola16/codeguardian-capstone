# Settings of the VM deployment, shared by infra/vm/start.sh and the incident drill
# (scripts/incident_drill.py --ssh). Source it from the repository root:  . infra/vm/env.sh
# Sets the exports below and DC, the docker compose command with all three files, so that
# every container recreated on the VM gets the same configuration.
# shellcheck shell=bash
[ -f .vm-settings ] || { echo "first run: set CADDY_DOMAIN and MY_IP (see infra/vm/start.sh)"; exit 1; }
# shellcheck disable=SC1091
. ./.vm-settings
export CADDY_DOMAIN ALLOWED_IPS="$MY_IP" CG_ENVIRONMENT=azure-vm
export GRAFANA_ROOT_URL="https://$CADDY_DOMAIN/grafana/" GRAFANA_SUB_PATH=false
export GRAFANA_PUBLIC_URL="https://$CADDY_DOMAIN/grafana/" PUBLIC_BASE_URL="https://$CADDY_DOMAIN"
export KIBANA_BASE_PATH=/kibana KIBANA_REWRITE_BASE_PATH=true
DC="docker compose -f docker-compose.yml -f docker-compose.monitoring.yml -f docker-compose.elk.yml -f docker-compose.vm.yml"
