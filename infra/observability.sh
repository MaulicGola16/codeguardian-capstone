#!/usr/bin/env bash
# CodeGuardian AI: Application Insights, workbook and budget alert (Phase 13).
#
# Run in Azure Cloud Shell (Bash), from the repository root, after infra/deploy.sh:
#   RG=Azure SUFFIX=maulic BUDGET_EMAIL=you@example.com bash infra/observability.sh
#   RG=Azure SUFFIX=maulic bash infra/deploy.sh      # redeploy: apps get the connection string
#
# Creates (only if missing):
#   appi-codeguard-$SUFFIX   workspace-based Application Insights on law-codeguard-$SUFFIX
#   Key Vault secret         appinsights-connection-string (deploy.sh wires it into the
#                            orchestrator and the five agents)
#   workbook                 "CodeGuardian AI" (infra/workbook.json): scans/day, average
#                            duration, block rate, validator rejection rate, cost per scan
#   budget                   budget-codeguard-$SUFFIX: monthly, BUDGET_AMOUNT USD (default
#                            20), filtered to this deployment's resources (the resource
#                            group is shared); e-mails BUDGET_EMAIL at 80% actual and 100%
#                            forecast. Skipped when BUDGET_EMAIL is not set.
# The connection string is written to Key Vault through a temporary file, never printed.
set -euo pipefail

RG=${RG:-Azure}
LOCATION=${LOCATION:-eastus}
SUFFIX=${SUFFIX:-maulic}
BUDGET_AMOUNT=${BUDGET_AMOUNT:-20}
BUDGET_EMAIL=${BUDGET_EMAIL:-}
PYTHON=${PYTHON:-python3}

LAW=law-codeguard-${SUFFIX}
KV=kv-codeguard-${SUFFIX}
APPI=appi-codeguard-${SUFFIX}
BUDGET=budget-codeguard-${SUFFIX}

step() { printf '\n== %s\n' "$*"; }
exists() { "$@" >/dev/null 2>&1; }

SUB=$(az account show --query id -o tsv)
az extension add --name application-insights --upgrade --only-show-errors >/dev/null

step "Application Insights $APPI"
LAW_ID=$(az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query id -o tsv)
exists az monitor app-insights component show -g "$RG" --app "$APPI" ||
  az monitor app-insights component create -g "$RG" --app "$APPI" -l "$LOCATION" \
    --kind web --application-type web --workspace "$LAW_ID" -o none
APPI_ID=$(az monitor app-insights component show -g "$RG" --app "$APPI" --query id -o tsv)

step "Key Vault secret appinsights-connection-string"
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
az monitor app-insights component show -g "$RG" --app "$APPI" \
  --query connectionString -o tsv | tr -d '\r\n' >"$tmp"
az keyvault secret set --vault-name "$KV" -n appinsights-connection-string \
  --file "$tmp" --encoding utf-8 -o none
rm -f "$tmp"
echo "  stored"

step "workbook CodeGuardian AI"
# Stable name per deployment, so re-running updates the same workbook.
WB_NAME=$("$PYTHON" -c "import uuid,sys; print(uuid.uuid5(uuid.NAMESPACE_URL, sys.argv[1]))" \
  "codeguardian-workbook-$SUFFIX")
WB_BODY=$(mktemp)
"$PYTHON" - "$LOCATION" "$APPI_ID" >"$WB_BODY" <<'PY'
import json, sys
location, source = sys.argv[1], sys.argv[2]
with open("infra/workbook.json", encoding="utf-8") as f:
    data = json.load(f)
data["fallbackResourceIds"] = [source]
print(json.dumps({
    "location": location,
    "kind": "shared",
    "properties": {
        "displayName": "CodeGuardian AI",
        "category": "workbook",
        "sourceId": source.lower(),
        "serializedData": json.dumps(data),
    },
}))
PY
az rest --method put \
  --url "https://management.azure.com/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.Insights/workbooks/$WB_NAME?api-version=2022-04-01" \
  --body @"$WB_BODY" -o none
rm -f "$WB_BODY"
echo "  Portal: Application Insights $APPI > Workbooks > CodeGuardian AI"

step "budget $BUDGET"
if [ -z "$BUDGET_EMAIL" ]; then
  echo "  BUDGET_EMAIL not set: skipped"
else
  # Only this deployment's resources: the resource group also holds other people's.
  IDS=$(az resource list -g "$RG" --query "[?contains(name, '$SUFFIX')].id" -o json)
  BUDGET_BODY=$(mktemp)
  "$PYTHON" - "$BUDGET_AMOUNT" "$BUDGET_EMAIL" "$IDS" >"$BUDGET_BODY" <<'PY'
import datetime, json, sys
amount, email, ids = float(sys.argv[1]), sys.argv[2], json.loads(sys.argv[3])
start = datetime.date.today().replace(day=1)
end = start.replace(year=start.year + 1)
alert = lambda threshold, kind: {
    "enabled": True, "operator": "GreaterThan", "threshold": threshold,
    "thresholdType": kind, "contactEmails": [email],
}
print(json.dumps({"properties": {
    "category": "Cost",
    "amount": amount,
    "timeGrain": "Monthly",
    "timePeriod": {"startDate": f"{start}T00:00:00Z", "endDate": f"{end}T00:00:00Z"},
    "filter": {"dimensions": {"name": "ResourceId", "operator": "In", "values": ids}},
    "notifications": {
        "actual-80": alert(80, "Actual"),
        "forecast-100": alert(100, "Forecasted"),
    },
}}))
PY
  az rest --method put \
    --url "https://management.azure.com/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.Consumption/budgets/$BUDGET?api-version=2023-05-01" \
    --body @"$BUDGET_BODY" -o none
  rm -f "$BUDGET_BODY"
  echo "  $BUDGET_AMOUNT USD/month over $(echo "$IDS" | "$PYTHON" -c 'import json,sys; print(len(json.load(sys.stdin)))') resources"
fi

step "done"
echo "Next: RG=$RG SUFFIX=$SUFFIX bash infra/deploy.sh   (apps pick up the connection string)"
