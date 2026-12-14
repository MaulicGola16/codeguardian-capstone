#!/usr/bin/env bash
# CodeGuardian AI: deploy everything to Azure Container Apps (project guide, Phase 12).
#
#   az login
#   RG=Azure LOCATION=eastus SUFFIX=maulic bash infra/deploy.sh
#
# Repeatable: each resource is created only if it does not exist, and apps are updated
# to the images of the current git commit. To start again in a new resource group, set
# RG (and a new SUFFIX, since registry, Key Vault and storage names are global).
#
# Creates: container registry (Basic), Log Analytics workspace, Container Apps
# environment, storage account with file shares 'work' (repo-mcp + analysis-mcp) and
# 'state' (orchestrator checkpoints and reports), user-assigned managed identity, Key Vault
# (access policies: the identity may read secrets), and 9 Container Apps.
#
# Secrets are read from .env and stored in Key Vault; apps reference them through the
# managed identity. Nothing secret is printed or passed on a command line.
#
# Settings: BUILD=acr (ACR Tasks, default) or BUILD=local (docker build + push).
set -euo pipefail

RG=${RG:-Azure}
LOCATION=${LOCATION:-eastus}
SUFFIX=${SUFFIX:-maulic}
BUILD=${BUILD:-acr}
PYTHON=${PYTHON:-python}
ENV_FILE=${ENV_FILE:-.env}

ACR=acrcodeguard${SUFFIX}
LAW=law-codeguard-${SUFFIX}
CAE=cae-codeguard-${SUFFIX}
KV=kv-codeguard-${SUFFIX}
IDENTITY=id-codeguard-${SUFFIX}
STORAGE=stcodeguard${SUFFIX}
# Tag images with the last commit that changed what goes into them, so infra-only
# commits do not rebuild anything.
TAG=${TAG:-$(git log -1 --format=%h --abbrev=12 -- common rag services mcp_servers)}
OUT=.deploy

IMAGES=(
  "repo-mcp:mcp_servers/repo_mcp/Dockerfile"
  "analysis-mcp:mcp_servers/analysis_mcp/Dockerfile"
  "github-mcp:mcp_servers/github_mcp/Dockerfile"
  "scanner-agent:services/scanner_agent/Dockerfile"
  "validator-agent:services/code_validator_agent/Dockerfile"
  "report-agent:services/report_agent/Dockerfile"
  "report-validator-agent:services/report_validator_agent/Dockerfile"
  "pr-gate-agent:services/pr_gate_agent/Dockerfile"
  "orchestrator:services/orchestrator/Dockerfile"
)
# Key Vault secret name -> .env variable
SECRETS=(
  "aoai-api-key:AOAI_API_KEY"
  "search-api-key:SEARCH_API_KEY"
  "cosmos-key:COSMOS_KEY"
  "a2a-shared-secret:A2A_SHARED_SECRET"
  "orchestrator-api-token:ORCHESTRATOR_API_TOKEN"
  "webhook-secret:WEBHOOK_SECRET"
  "github-token:GITHUB_TOKEN"
)

step() { printf '\n== %s\n' "$*"; }
exists() { "$@" >/dev/null 2>&1; }
env_value() { grep -E "^$1=" "$ENV_FILE" | head -1 | cut -d= -f2- | tr -d '\r'; }
put_secret() {  # name, value (via a temporary file, never on the command line)
  local tmp; tmp=$(mktemp); chmod 600 "$tmp"
  printf '%s' "$2" > "$tmp"
  az keyvault secret set --vault-name "$KV" -n "$1" --file "$tmp" --encoding utf-8 -o none
  rm -f "$tmp"
}

az config set extension.use_dynamic_install=yes_without_prompt --only-show-errors >/dev/null
az extension add -n containerapp --upgrade --only-show-errors >/dev/null 2>&1 || true

step "registry $ACR"
exists az acr show -n "$ACR" -g "$RG" ||
  az acr create -n "$ACR" -g "$RG" -l "$LOCATION" --sku Basic --admin-enabled true -o none

step "images (tag $TAG, build: $BUILD)"
for entry in "${IMAGES[@]}"; do
  name=${entry%%:*}; dockerfile=${entry#*:}
  if exists az acr repository show -n "$ACR" --image "$name:$TAG"; then
    echo "  $name:$TAG already in $ACR"; continue
  fi
  if [ "$BUILD" = "acr" ]; then
    az acr build -r "$ACR" -g "$RG" -t "$name:$TAG" -f "$dockerfile" . --no-logs -o none
  else
    docker build -q -t "$ACR.azurecr.io/$name:$TAG" -f "$dockerfile" . >/dev/null
    az acr login -n "$ACR" >/dev/null
    docker push -q "$ACR.azurecr.io/$name:$TAG" >/dev/null
  fi
  echo "  built $name:$TAG"
done

step "Log Analytics $LAW"
exists az monitor log-analytics workspace show -g "$RG" -n "$LAW" ||
  az monitor log-analytics workspace create -g "$RG" -n "$LAW" -l "$LOCATION" -o none
LAW_ID=$(az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query customerId -o tsv)

step "Container Apps environment $CAE"
if ! exists az containerapp env show -n "$CAE" -g "$RG"; then
  LAW_KEY=$(az monitor log-analytics workspace get-shared-keys -g "$RG" -n "$LAW" \
    --query primarySharedKey -o tsv)
  az containerapp env create -n "$CAE" -g "$RG" -l "$LOCATION" \
    --logs-workspace-id "$LAW_ID" --logs-workspace-key "$LAW_KEY" -o none
fi
ENV_ID=$(az containerapp env show -n "$CAE" -g "$RG" --query id -o tsv)

step "storage $STORAGE (file shares work, state)"
exists az storage account show -n "$STORAGE" -g "$RG" ||
  az storage account create -n "$STORAGE" -g "$RG" -l "$LOCATION" --sku Standard_LRS \
    --kind StorageV2 --min-tls-version TLS1_2 --allow-blob-public-access false -o none
ST_KEY=$(az storage account keys list -n "$STORAGE" -g "$RG" --query "[0].value" -o tsv)
for share in work state; do
  exists az storage share-rm show -g "$RG" --storage-account "$STORAGE" -n "$share" ||
    az storage share-rm create -g "$RG" --storage-account "$STORAGE" -n "$share" --quota 10 \
      -o none
  az containerapp env storage set -n "$CAE" -g "$RG" --storage-name "$share-share" \
    --azure-file-account-name "$STORAGE" --azure-file-account-key "$ST_KEY" \
    --azure-file-share-name "$share" --access-mode ReadWrite -o none
done

step "managed identity $IDENTITY"
exists az identity show -n "$IDENTITY" -g "$RG" ||
  az identity create -n "$IDENTITY" -g "$RG" -l "$LOCATION" -o none
IDENTITY_ID=$(az identity show -n "$IDENTITY" -g "$RG" --query id -o tsv)
IDENTITY_PRINCIPAL=$(az identity show -n "$IDENTITY" -g "$RG" --query principalId -o tsv)

step "Key Vault $KV (access policies)"
exists az keyvault show -n "$KV" -g "$RG" ||
  az keyvault create -n "$KV" -g "$RG" -l "$LOCATION" --enable-rbac-authorization false -o none
ME=$(az ad signed-in-user show --query id -o tsv)
az keyvault set-policy -n "$KV" -g "$RG" --object-id "$ME" \
  --secret-permissions get list set delete -o none
az keyvault set-policy -n "$KV" -g "$RG" --object-id "$IDENTITY_PRINCIPAL" \
  --secret-permissions get list -o none
KV_URI=$(az keyvault show -n "$KV" -g "$RG" --query properties.vaultUri -o tsv)

step "secrets"
for entry in "${SECRETS[@]}"; do
  name=${entry%%:*}; var=${entry#*:}; value=$(env_value "$var")
  if [ -z "$value" ]; then echo "  $name: $var is empty in $ENV_FILE (skipped)"; continue; fi
  put_secret "$name" "$value"; echo "  $name"
done
put_secret acr-password "$(az acr credential show -n "$ACR" --query 'passwords[0].value' -o tsv)"
echo "  acr-password"

# Application Insights (Phase 13, infra/observability.sh): wired in once its secret exists
APPINSIGHTS=()
exists az keyvault secret show --vault-name "$KV" -n appinsights-connection-string &&
  APPINSIGHTS=(--appinsights) && echo "  appinsights-connection-string (from observability.sh)"

render() {
  "$PYTHON" infra/render_apps.py "${APPINSIGHTS[@]}" --out "$OUT" --env-id "$ENV_ID" --acr "$ACR" \
    --identity-id "$IDENTITY_ID" --kv-uri "$KV_URI" --tag "$TAG" --location "$LOCATION" \
    --settings "$ENV_FILE" "$@" >/dev/null
}
deploy_app() {
  if exists az containerapp show -n "$1" -g "$RG"; then
    az containerapp update -n "$1" -g "$RG" --yaml "$OUT/$1.yaml" -o none
  else
    az containerapp create -n "$1" -g "$RG" --yaml "$OUT/$1.yaml" -o none
  fi
  echo "  $1"
}

step "container apps"
render
for app in repo-mcp analysis-mcp github-mcp scanner-agent validator-agent report-agent \
           report-validator-agent pr-gate-agent orchestrator; do
  deploy_app "$app"
done

FQDN=$(az containerapp show -n orchestrator -g "$RG" \
  --query properties.configuration.ingress.fqdn -o tsv)
render --public-url "https://$FQDN" --only orchestrator
deploy_app orchestrator
rm -rf "$OUT"

step "done"
echo "Orchestrator: https://$FQDN  (health: https://$FQDN/health)"
echo "GitHub webhook URL: https://$FQDN/webhooks/github  (secret: WEBHOOK_SECRET from .env)"
