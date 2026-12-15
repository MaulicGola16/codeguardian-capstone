#!/usr/bin/env bash
# CodeGuardian AI: read-only check of every Azure resource the project needs.
# Changes nothing and prints no secret values. Run in Azure Cloud Shell (Bash):
#   RG=Azure SUFFIX=maulic bash infra/check.sh
# Every line ends in OK or MISSING; MISSING lines say which script recreates it.
RG=${RG:-Azure}
SUFFIX=${SUFFIX:-maulic}
SUB=$(az account show --query id -o tsv)
ok() { printf '  OK       %s\n' "$*"; }
missing() { printf '  MISSING  %s\n' "$*"; }
have() { "$@" >/dev/null 2>&1; }
az extension add --name application-insights --only-show-errors >/dev/null 2>&1
az extension add --name containerapp --only-show-errors >/dev/null 2>&1

echo "== Deployment resources (recreate with: RG=$RG SUFFIX=$SUFFIX bash infra/deploy.sh)"
for spec in "acr show -n acrcodeguard$SUFFIX:container registry acrcodeguard$SUFFIX" \
            "monitor log-analytics workspace show -n law-codeguard-$SUFFIX:Log Analytics law-codeguard-$SUFFIX" \
            "containerapp env show -n cae-codeguard-$SUFFIX:Container Apps environment cae-codeguard-$SUFFIX" \
            "storage account show -n stcodeguard$SUFFIX:storage account stcodeguard$SUFFIX" \
            "identity show -n id-codeguard-$SUFFIX:managed identity id-codeguard-$SUFFIX" \
            "keyvault show -n kv-codeguard-$SUFFIX:Key Vault kv-codeguard-$SUFFIX"; do
  cmd=${spec%%:*}; label=${spec#*:}
  # shellcheck disable=SC2086
  if have az $cmd -g "$RG"; then ok "$label"; else missing "$label"; fi
done

echo "== Container Apps (9 expected)"
for app in orchestrator scanner-agent validator-agent report-agent report-validator-agent \
           pr-gate-agent repo-mcp analysis-mcp github-mcp; do
  info=$(az containerapp show -n "$app" -g "$RG" --query \
    "[properties.provisioningState, properties.runningStatus, properties.template.containers[0].image]" \
    -o tsv 2>/dev/null | tr '\n' ' ')
  if [ -n "$info" ]; then ok "$app  ($info)"; else missing "$app"; fi
done

echo "== Images in the registry"
for repo in $(az acr repository list -n "acrcodeguard$SUFFIX" -o tsv 2>/dev/null); do
  ok "$repo: $(az acr repository show-tags -n "acrcodeguard$SUFFIX" --repository "$repo" \
      --orderby time_desc --top 1 -o tsv 2>/dev/null)"
done

echo "== Key Vault secrets (names only; 9 expected)"
names=$(az keyvault secret list --vault-name "kv-codeguard-$SUFFIX" --query "[].name" -o tsv 2>/dev/null)
for s in aoai-api-key search-api-key cosmos-key a2a-shared-secret orchestrator-api-token \
         webhook-secret github-token acr-password appinsights-connection-string; do
  if echo "$names" | grep -qx "$s"; then ok "$s"; else
    case $s in appinsights-*) missing "$s (infra/observability.sh)";; *) missing "$s (infra/deploy.sh)";; esac
  fi
done

echo "== Observability and cost (recreate with: infra/observability.sh)"
if have az monitor app-insights component show -g "$RG" --app "appi-codeguard-$SUFFIX"; then
  ok "Application Insights appi-codeguard-$SUFFIX"; else missing "Application Insights appi-codeguard-$SUFFIX"; fi
wb=$(az rest --url "https://management.azure.com/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.Insights/workbooks?category=workbook&api-version=2022-04-01" \
  --query "value[?properties.displayName=='CodeGuardian AI'] | length(@)" -o tsv 2>/dev/null)
if [ "${wb:-0}" -ge 1 ]; then ok "workbook CodeGuardian AI"; else missing "workbook CodeGuardian AI"; fi
budget=$(az rest --url "https://management.azure.com/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.Consumption/budgets/budget-codeguard-$SUFFIX?api-version=2023-05-01" \
  --query "[properties.amount, join(',', properties.notifications.*.contactEmails[])]" -o tsv 2>/dev/null | tr '\n' ' ')
if [ -n "$budget" ]; then
  ok "budget budget-codeguard-$SUFFIX ($budget)"
  echo "$budget" | grep -q "example.com" && echo "           ^ alert e-mail is still the example address: re-run observability.sh with BUDGET_EMAIL"
else missing "budget budget-codeguard-$SUFFIX"; fi

echo "== Data and AI services (created by hand in Phase 1; not recreated by any script)"
for name in Foundry-LLMD srch-codeguard-maulic cosmos-maulic; do
  where=$(az resource list --name "$name" --query "[0].[type, resourceGroup, location]" -o tsv 2>/dev/null | tr '\n' ' ')
  if [ -n "$where" ]; then ok "$name  ($where)"; else missing "$name (ask before recreating: the index and data live here)"; fi
done

echo "== Public endpoint"
fqdn=$(az containerapp show -n orchestrator -g "$RG" --query properties.configuration.ingress.fqdn -o tsv 2>/dev/null)
if [ -n "$fqdn" ] && curl -sf -m 60 "https://$fqdn/health" >/dev/null; then ok "https://$fqdn/health"
else missing "orchestrator health endpoint"; fi
