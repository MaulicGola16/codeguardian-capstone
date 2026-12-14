# Deploying in the Azure portal (Phase 12, manual)

Use this when `infra/deploy.sh` cannot run (for example, the Azure CLI cannot get the
multi-factor sign-in your organisation requires). Everything goes in resource group
**Azure**, region **East US**. Names match the script, so you can switch back to it later.

**Easier alternative**: open **Cloud Shell** in the portal (its sign-in already has MFA),
upload `.env`, and run the script there:

```bash
git clone https://github.com/MaulicGola16/codeguardian-capstone.git && cd codeguardian-capstone
mv ~/.env .env                       # after Upload (Manage files > Upload) of your .env
PYTHON=python3 RG=Azure LOCATION=eastus SUFFIX=maulic bash infra/deploy.sh
rm .env
```

## 1. Container registry

Create **Container registry** `acrcodeguardmaulic`, pricing plan **Basic**. When created:
**Settings → Access keys → Admin user: on**. Copy *password* into your local `.env` as
`ACR_PASSWORD=` (not into chat). Claude then builds and pushes the 9 images from this PC
and tells you the image tag.

## 2. Managed identity

Create **Managed Identity** (user-assigned) `id-codeguard-maulic`.

## 3. Key Vault

Create **Key vault** `kv-codeguard-maulic`. On the **Access configuration** tab choose
**Vault access policy**. Add access policies:

- yourself: Secret permissions **Get, List, Set, Delete**
- `id-codeguard-maulic`: Secret permissions **Get, List**

Then **Objects → Secrets → Generate/Import** these (value = the line in `.env`):

| Secret name | Value from |
|---|---|
| `aoai-api-key` | `AOAI_API_KEY` |
| `search-api-key` | `SEARCH_API_KEY` |
| `cosmos-key` | `COSMOS_KEY` |
| `a2a-shared-secret` | `A2A_SHARED_SECRET` |
| `orchestrator-api-token` | `ORCHESTRATOR_API_TOKEN` |
| `webhook-secret` | `WEBHOOK_SECRET` |
| `github-token` | `GITHUB_TOKEN` |
| `acr-password` | the registry admin password (step 1) |

## 4. Storage

Create **Storage account** `stcodeguardmaulic` (Standard, LRS). **Data storage → File
shares**: add `work` and `state` (quota 10 GiB each).

## 5. Container Apps environment

Create **Container Apps Environment** `cae-codeguard-maulic`, plan **Consumption**, with a
new Log Analytics workspace `law-codeguard-maulic`. When created: **Settings → Azure
Files → Add** twice:

- name `work-share`, account `stcodeguardmaulic`, key (storage account → Access keys),
  share `work`, access **Read/Write**
- name `state-share`, same account, share `state`, **Read/Write**

## 6. Container Apps (9)

For each app: **Create → Container App** in environment `cae-codeguard-maulic`:

- **Container**: image source *Azure Container Registry* `acrcodeguardmaulic`, the image
  below, CPU / memory as listed.
- **Ingress**: enabled, target port **8000**, as listed.
- After creation, under the app:
  - **Identity → User assigned → Add** `id-codeguard-maulic`.
  - **Secrets → Add**, type **Key Vault reference**, URL
    `https://kv-codeguard-maulic.vault.azure.net/secrets/<name>`, identity
    `id-codeguard-maulic`, for each secret listed.
  - **Containers → Edit and deploy**: add the environment variables (secrets as
    *Reference a secret*), add the volume mounts, then **Scale**: min / max replicas
    and an HTTP rule with 10 concurrent requests.

| App | Image | Ingress | CPU / memory | Replicas | Secrets (env var → secret) | Volume |
|---|---|---|---|---|---|---|
| **repo-mcp** | `repo-mcp:<tag>` | Internal, allow insecure HTTP | 0.5 / 1Gi | 0–2 | — | `work-share` at `/work` |
| | Environment variables: `MCP_HOST=0.0.0.0`, `MCP_PORT=8000`, `CG_WORK_ROOT=/work`, `CG_ALLOWED_GIT_HOSTS=github.com`, `MCP_ALLOWED_HOSTS=repo-mcp,repo-mcp:80,repo-mcp:8000` | | | | | |
| **analysis-mcp** | `analysis-mcp:<tag>` | Internal, allow insecure HTTP | 1.0 / 2Gi | 0–2 | — | `work-share` at `/work` |
| | Environment variables: `MCP_HOST=0.0.0.0`, `MCP_PORT=8000`, `CG_WORK_ROOT=/work`, `MCP_ALLOWED_HOSTS=analysis-mcp,analysis-mcp:80,analysis-mcp:8000` | | | | | |
| **github-mcp** | `github-mcp:<tag>` | Internal, allow insecure HTTP | 0.25 / 0.5Gi | 0–2 | `GITHUB_TOKEN` → secret `github-token` | — |
| | Environment variables: `MCP_HOST=0.0.0.0`, `MCP_PORT=8000`, `MCP_ALLOWED_HOSTS=github-mcp,github-mcp:80,github-mcp:8000` | | | | | |
| **scanner-agent** | `scanner-agent:<tag>` | Internal, allow insecure HTTP | 0.5 / 1Gi | 0–5 | `A2A_SHARED_SECRET` → secret `a2a-shared-secret`, `AOAI_API_KEY` → secret `aoai-api-key`, `SEARCH_API_KEY` → secret `search-api-key` | — |
| | Environment variables: `A2A_HOST=0.0.0.0`, `A2A_PORT=8000`, `A2A_PUBLIC_URL=http://scanner-agent/`, `REPO_MCP_URL=http://repo-mcp/mcp`, `ANALYSIS_MCP_URL=http://analysis-mcp/mcp`, `AOAI_ENDPOINT=<from .env>`, `CHAT_DEPLOYMENT=<from .env>`, `EMBED_DEPLOYMENT=<from .env>`, `SEARCH_ENDPOINT=<from .env>`, `SEARCH_INDEX=<from .env>` | | | | | |
| **validator-agent** | `validator-agent:<tag>` | Internal, allow insecure HTTP | 0.5 / 1Gi | 0–5 | `A2A_SHARED_SECRET` → secret `a2a-shared-secret`, `AOAI_API_KEY` → secret `aoai-api-key`, `SEARCH_API_KEY` → secret `search-api-key`, `COSMOS_KEY` → secret `cosmos-key` | — |
| | Environment variables: `A2A_HOST=0.0.0.0`, `A2A_PORT=8000`, `A2A_PUBLIC_URL=http://validator-agent/`, `REPO_MCP_URL=http://repo-mcp/mcp`, `ANALYSIS_MCP_URL=http://analysis-mcp/mcp`, `AOAI_ENDPOINT=<from .env>`, `CHAT_DEPLOYMENT=<from .env>`, `EMBED_DEPLOYMENT=<from .env>`, `SEARCH_ENDPOINT=<from .env>`, `SEARCH_INDEX=<from .env>`, `COSMOS_ENDPOINT=<from .env>`, `COSMOS_DB=<from .env>` | | | | | |
| **report-agent** | `report-agent:<tag>` | Internal, allow insecure HTTP | 0.25 / 0.5Gi | 0–3 | `A2A_SHARED_SECRET` → secret `a2a-shared-secret` | — |
| | Environment variables: `A2A_HOST=0.0.0.0`, `A2A_PORT=8000`, `A2A_PUBLIC_URL=http://report-agent/` | | | | | |
| **report-validator-agent** | `report-validator-agent:<tag>` | Internal, allow insecure HTTP | 0.25 / 0.5Gi | 0–3 | `A2A_SHARED_SECRET` → secret `a2a-shared-secret`, `AOAI_API_KEY` → secret `aoai-api-key` | — |
| | Environment variables: `A2A_HOST=0.0.0.0`, `A2A_PORT=8000`, `A2A_PUBLIC_URL=http://report-validator-agent/`, `REPO_MCP_URL=http://repo-mcp/mcp`, `ANALYSIS_MCP_URL=http://analysis-mcp/mcp`, `AOAI_ENDPOINT=<from .env>`, `CHAT_DEPLOYMENT=<from .env>` | | | | | |
| **pr-gate-agent** | `pr-gate-agent:<tag>` | Internal, allow insecure HTTP | 0.25 / 0.5Gi | 0–3 | `A2A_SHARED_SECRET` → secret `a2a-shared-secret` | — |
| | Environment variables: `A2A_HOST=0.0.0.0`, `A2A_PORT=8000`, `A2A_PUBLIC_URL=http://pr-gate-agent/`, `GITHUB_MCP_URL=http://github-mcp/mcp` | | | | | |
| **orchestrator** | `orchestrator:<tag>` | **External** | 0.5 / 1Gi | 1–1 | `A2A_SHARED_SECRET` → secret `a2a-shared-secret`, `ORCHESTRATOR_API_TOKEN` → secret `orchestrator-api-token`, `WEBHOOK_SECRET` → secret `webhook-secret`, `COSMOS_KEY` → secret `cosmos-key` | `state-share` at `/state` |
| | Environment variables: `A2A_ENABLED=true`, `SCANNER_A2A_URL=http://scanner-agent/`, `VALIDATOR_A2A_URL=http://validator-agent/`, `REPORT_A2A_URL=http://report-agent/`, `REPORT_VALIDATOR_A2A_URL=http://report-validator-agent/`, `PRGATE_A2A_URL=http://pr-gate-agent/`, `GITHUB_MCP_URL=http://github-mcp/mcp`, `CHECKPOINT_PATH=/state/checkpoints.sqlite`, `REPORT_DIR=/state/reports`, `ORCHESTRATOR_ALLOW_LOCAL=0`, `A2A_TIMEOUT_SECONDS=240`, `SCAN_TIMEOUT_SECONDS=900`, `COSMOS_ENDPOINT=<from .env>`, `COSMOS_DB=<from .env>`, `OVERRIDE_REVIEWERS=<from .env>`, `PUBLIC_BASE_URL=https://<orchestrator URL>` (after it exists) | | | | | |

Every app also gets `LOG_LEVEL=INFO`.

## 7. Check

Open `https://<orchestrator URL>/health` → `{"status":"ok"}`. Then tell Claude the URL;
it sets the GitHub webhook details and runs the end-to-end PR test.
