#!/usr/bin/env bash
# Remove everything infra/deploy.sh created (same RG and SUFFIX). Leaves the resource
# group, Foundry, AI Search and Cosmos DB alone.
#
#   RG=Azure SUFFIX=maulic bash infra/destroy.sh
set -euo pipefail
RG=${RG:-Azure}
SUFFIX=${SUFFIX:-maulic}

for app in orchestrator pr-gate-agent report-validator-agent report-agent validator-agent \
           scanner-agent github-mcp analysis-mcp repo-mcp; do
  az containerapp delete -n "$app" -g "$RG" --yes -o none 2>/dev/null && echo "deleted $app" || true
done
az containerapp env delete -n "cae-codeguard-$SUFFIX" -g "$RG" --yes -o none 2>/dev/null || true
az monitor log-analytics workspace delete -n "law-codeguard-$SUFFIX" -g "$RG" --yes --force true -o none 2>/dev/null || true
az acr delete -n "acrcodeguard$SUFFIX" -g "$RG" --yes -o none 2>/dev/null || true
az storage account delete -n "stcodeguard$SUFFIX" -g "$RG" --yes -o none 2>/dev/null || true
# Phase 13 (infra/observability.sh): workbook, budget, Application Insights
SUB=$(az account show --query id -o tsv)
WB=$(python3 -c "import uuid,sys; print(uuid.uuid5(uuid.NAMESPACE_URL, sys.argv[1]))" "codeguardian-workbook-$SUFFIX")
az rest --method delete --url "https://management.azure.com/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.Insights/workbooks/$WB?api-version=2022-04-01" -o none 2>/dev/null || true
az rest --method delete --url "https://management.azure.com/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.Consumption/budgets/budget-codeguard-$SUFFIX?api-version=2023-05-01" -o none 2>/dev/null || true
az monitor app-insights component delete -g "$RG" --app "appi-codeguard-$SUFFIX" -o none 2>/dev/null || true
az keyvault delete -n "kv-codeguard-$SUFFIX" -g "$RG" -o none 2>/dev/null || true
az identity delete -n "id-codeguard-$SUFFIX" -g "$RG" -o none 2>/dev/null || true
echo "done (Key Vault is soft-deleted; purge it with: az keyvault purge -n kv-codeguard-$SUFFIX)"
