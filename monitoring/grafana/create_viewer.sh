#!/usr/bin/env bash
# Read-only Grafana login for a reviewer (v1.1 Phase 16: "give access to a reviewer with a
# read-only role and verify that the dashboards load for that user").
#   bash monitoring/grafana/create_viewer.sh        (from the repository root; run by start.sh)
# Creates user "reviewer" with the Viewer role, or resets its password if it exists.
# Needs GRAFANA_ADMIN_PASSWORD and GRAFANA_VIEWER_PASSWORD in .env; skips if the latter is
# empty. Passwords go to curl on stdin, never on the command line.
set -euo pipefail
GRAFANA=${GRAFANA_URL:-http://127.0.0.1:3000}
USER_LOGIN=${GRAFANA_VIEWER_USER:-reviewer}
val() { { grep -E "^$1=" .env || true; } | head -1 | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//'; }
ADMIN_USER=$(val GRAFANA_ADMIN_USER); ADMIN_USER=${ADMIN_USER:-admin}
ADMIN_PW=$(val GRAFANA_ADMIN_PASSWORD)
VIEWER_PW=$(val GRAFANA_VIEWER_PASSWORD)
[ -n "$VIEWER_PW" ] || { echo "reviewer login: GRAFANA_VIEWER_PASSWORD not set in .env, skipped"; exit 0; }

api() {  # api METHOD PATH [JSON]: admin basic auth and body via a curl config on stdin
  local method=$1 path=$2 body=${3:-}
  {
    printf 'user = "%s:%s"\n' "$ADMIN_USER" "$ADMIN_PW"
    [ -n "$body" ] && printf 'data = %s\n' "$(printf '%s' "$body" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')"
    true
  } | curl -sS -K - -X "$method" -H 'Content-Type: application/json' "$GRAFANA$path"
}
json_str() { python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1"; }

for _ in $(seq 1 30); do curl -fsS "$GRAFANA/api/health" >/dev/null 2>&1 && break; sleep 2; done
id=$(api GET "/api/users/lookup?loginOrEmail=$USER_LOGIN" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("id",""))' 2>/dev/null || true)
if [ -z "$id" ]; then
  id=$(api POST /api/admin/users "{\"name\":\"Reviewer (read-only)\",\"login\":\"$USER_LOGIN\",\"password\":$(json_str "$VIEWER_PW"),\"OrgId\":1}" \
       | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
  echo "reviewer login: created user $USER_LOGIN"
else
  api PUT "/api/admin/users/$id/password" "{\"password\":$(json_str "$VIEWER_PW")}" >/dev/null
  echo "reviewer login: user $USER_LOGIN exists, password reset from .env"
fi
api PATCH "/api/org/users/$id" '{"role":"Viewer"}' >/dev/null
echo "reviewer login: $USER_LOGIN has the Viewer role (read-only)"
