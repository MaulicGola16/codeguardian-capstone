"""Render the Container Apps definitions (YAML; JSON is valid YAML) for deploy.sh.

    python infra/render_apps.py --out .deploy/apps --env-id ... --acr ... --identity-id ...
        --kv-uri ... --tag <git sha>

Ingress: the Orchestrator is external (webhook and API); every other app is internal and
reachable only from inside the Container Apps environment, as http://<app-name>.
Secrets are Key Vault references read with the user-assigned managed identity; each app
gets only the secrets and settings it uses.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


# Containers listen on all interfaces; Container Apps ingress decides who can reach them.
def kv(name: str) -> str:
    """A Key Vault secret name (the value stays in Key Vault)."""
    return name


ALL_INTERFACES = "0.0.0.0"  # noqa: S104  # nosec B104

# app -> image, internal/external, cpu, memory, min/max replicas, secrets, extra env
APPS: dict[str, dict] = {
    "repo-mcp": {
        "image": "repo-mcp",
        "cpu": 0.5,
        "mem": "1Gi",
        "min": 0,
        "max": 2,
        "volumes": {"work": "/work"},
        "env": {
            "MCP_HOST": ALL_INTERFACES,
            "MCP_PORT": "8000",
            "CG_WORK_ROOT": "/work",
            "CG_ALLOWED_GIT_HOSTS": "github.com",
            "MCP_ALLOWED_HOSTS": "repo-mcp,repo-mcp:80,repo-mcp:8000",
        },
    },
    "analysis-mcp": {
        "image": "analysis-mcp",
        "cpu": 1.0,
        "mem": "2Gi",
        "min": 0,
        "max": 2,
        "volumes": {"work": "/work"},
        "env": {
            "MCP_HOST": ALL_INTERFACES,
            "MCP_PORT": "8000",
            "CG_WORK_ROOT": "/work",
            "MCP_ALLOWED_HOSTS": "analysis-mcp,analysis-mcp:80,analysis-mcp:8000",
        },
    },
    "github-mcp": {
        "image": "github-mcp",
        "cpu": 0.25,
        "mem": "0.5Gi",
        "min": 0,
        "max": 2,
        "secrets": {"GITHUB_TOKEN": kv("github-token")},
        "env": {
            "MCP_HOST": ALL_INTERFACES,
            "MCP_PORT": "8000",
            "MCP_ALLOWED_HOSTS": "github-mcp,github-mcp:80,github-mcp:8000",
        },
    },
    "scanner-agent": {
        "image": "scanner-agent",
        "cpu": 0.5,
        "mem": "1Gi",
        "min": 0,
        "max": 5,
        "secrets": {
            "A2A_SHARED_SECRET": kv("a2a-shared-secret"),
            "AOAI_API_KEY": kv("aoai-api-key"),
            "SEARCH_API_KEY": kv("search-api-key"),
        },
        "env_from": [
            "AOAI_ENDPOINT",
            "CHAT_DEPLOYMENT",
            "EMBED_DEPLOYMENT",
            "SEARCH_ENDPOINT",
            "SEARCH_INDEX",
        ],
        "env": {
            "REPO_MCP_URL": "http://repo-mcp/mcp",
            "ANALYSIS_MCP_URL": "http://analysis-mcp/mcp",
        },
    },
    "validator-agent": {
        "image": "validator-agent",
        "cpu": 0.5,
        "mem": "1Gi",
        "min": 0,
        "max": 5,
        "secrets": {
            "A2A_SHARED_SECRET": kv("a2a-shared-secret"),
            "AOAI_API_KEY": kv("aoai-api-key"),
            "SEARCH_API_KEY": kv("search-api-key"),
            "COSMOS_KEY": kv("cosmos-key"),
        },
        "env_from": [
            "AOAI_ENDPOINT",
            "CHAT_DEPLOYMENT",
            "EMBED_DEPLOYMENT",
            "SEARCH_ENDPOINT",
            "SEARCH_INDEX",
            "COSMOS_ENDPOINT",
            "COSMOS_DB",
        ],
        "env": {
            "REPO_MCP_URL": "http://repo-mcp/mcp",
            "ANALYSIS_MCP_URL": "http://analysis-mcp/mcp",
        },
    },
    "report-agent": {
        "image": "report-agent",
        "cpu": 0.25,
        "mem": "0.5Gi",
        "min": 0,
        "max": 3,
        "secrets": {"A2A_SHARED_SECRET": kv("a2a-shared-secret")},
    },
    "report-validator-agent": {
        "image": "report-validator-agent",
        "cpu": 0.25,
        "mem": "0.5Gi",
        "min": 0,
        "max": 3,
        "secrets": {
            "A2A_SHARED_SECRET": kv("a2a-shared-secret"),
            "AOAI_API_KEY": kv("aoai-api-key"),
        },
        "env_from": ["AOAI_ENDPOINT", "CHAT_DEPLOYMENT"],
        "env": {
            "REPO_MCP_URL": "http://repo-mcp/mcp",
            "ANALYSIS_MCP_URL": "http://analysis-mcp/mcp",
        },
    },
    "pr-gate-agent": {
        "image": "pr-gate-agent",
        "cpu": 0.25,
        "mem": "0.5Gi",
        "min": 0,
        "max": 3,
        "secrets": {"A2A_SHARED_SECRET": kv("a2a-shared-secret")},
        "env": {"GITHUB_MCP_URL": "http://github-mcp/mcp"},
    },
    # One replica: the run service keeps background tasks in process and the SQLite
    # checkpoint has a single writer (see README, Phase 12).
    "orchestrator": {
        "image": "orchestrator",
        "cpu": 0.5,
        "mem": "1Gi",
        "min": 1,
        "max": 1,
        "external": True,
        "volumes": {"state": "/state"},
        "secrets": {
            "A2A_SHARED_SECRET": kv("a2a-shared-secret"),
            "ORCHESTRATOR_API_TOKEN": kv("orchestrator-api-token"),
            "WEBHOOK_SECRET": kv("webhook-secret"),
            "COSMOS_KEY": kv("cosmos-key"),
        },
        "env_from": ["COSMOS_ENDPOINT", "COSMOS_DB", "OVERRIDE_REVIEWERS"],
        "env": {
            "A2A_ENABLED": "true",
            "SCANNER_A2A_URL": "http://scanner-agent/",
            "VALIDATOR_A2A_URL": "http://validator-agent/",
            "REPORT_A2A_URL": "http://report-agent/",
            "REPORT_VALIDATOR_A2A_URL": "http://report-validator-agent/",
            "PRGATE_A2A_URL": "http://pr-gate-agent/",
            "GITHUB_MCP_URL": "http://github-mcp/mcp",
            "CHECKPOINT_PATH": "/state/checkpoints.sqlite",
            "REPORT_DIR": "/state/reports",
            "ORCHESTRATOR_ALLOW_LOCAL": "0",
            "A2A_TIMEOUT_SECONDS": "240",
            "SCAN_TIMEOUT_SECONDS": "900",
        },
    },
}
AGENTS = {
    "scanner-agent",
    "validator-agent",
    "report-agent",
    "report-validator-agent",
    "pr-gate-agent",
}
STORAGE = {"work": "work-share", "state": "state-share"}
MOUNT_OPTIONS = {"work": "nobrl,noperm,mfsymlinks,cache=strict", "state": "nobrl,noperm,cache=none"}


def kv_secret(name: str, kv_uri: str, identity_id: str) -> dict:
    return {
        "name": name,
        "keyVaultUrl": f"{kv_uri.rstrip('/')}/secrets/{name}",
        "identity": identity_id,
    }


def render(app: str, spec: dict, a: argparse.Namespace, settings: dict[str, str]) -> dict:
    env = [{"name": "LOG_LEVEL", "value": "INFO"}]
    if app in AGENTS:
        env += [
            {"name": "A2A_HOST", "value": ALL_INTERFACES},
            {"name": "A2A_PORT", "value": "8000"},
            {"name": "A2A_PUBLIC_URL", "value": f"http://{app}/"},
        ]
    env += [{"name": k, "value": v} for k, v in spec.get("env", {}).items()]
    env += [{"name": k, "value": settings[k]} for k in spec.get("env_from", []) if settings.get(k)]
    if app == "orchestrator" and a.public_url:
        env.append({"name": "PUBLIC_BASE_URL", "value": a.public_url})
    secrets = dict(spec.get("secrets", {}))
    if a.appinsights:
        # metrics to Application Insights (Phase 13; MCP servers since Phase 14), from the
        # Key Vault secret infra/observability.sh creates
        secrets["APPLICATIONINSIGHTS_CONNECTION_STRING"] = kv("appinsights-connection-string")
    secret_names = sorted(set(secrets.values()) | {"acr-password"})
    env += [{"name": k, "secretRef": v} for k, v in secrets.items()]
    container = {
        "name": app,
        "image": f"{a.acr}.azurecr.io/{spec['image']}:{a.tag}",
        "env": env,
        "resources": {"cpu": spec["cpu"], "memory": spec["mem"]},
        "probes": [
            {
                "type": "Liveness",
                "httpGet": {"path": "/health", "port": 8000},
                "initialDelaySeconds": 10,
                "periodSeconds": 30,
            }
        ],
    }
    volumes = []
    if spec.get("volumes"):
        container["volumeMounts"] = [
            {"volumeName": v, "mountPath": p} for v, p in spec["volumes"].items()
        ]
        volumes = [
            {
                "name": v,
                "storageType": "AzureFile",
                "storageName": STORAGE[v],
                "mountOptions": MOUNT_OPTIONS[v],
            }
            for v in spec["volumes"]
        ]
    return {
        "location": a.location,
        "identity": {"type": "UserAssigned", "userAssignedIdentities": {a.identity_id: {}}},
        "properties": {
            "managedEnvironmentId": a.env_id,
            "configuration": {
                "activeRevisionsMode": "Single",
                "ingress": {
                    "external": bool(spec.get("external")),
                    "targetPort": 8000,
                    "transport": "http",
                    "allowInsecure": not spec.get("external"),
                },
                "registries": [
                    {
                        "server": f"{a.acr}.azurecr.io",
                        "username": a.acr,
                        "passwordSecretRef": "acr-password",
                    }
                ],
                "secrets": [kv_secret(n, a.kv_uri, a.identity_id) for n in secret_names],
            },
            "template": {
                "containers": [container],
                "scale": {
                    "minReplicas": spec["min"],
                    "maxReplicas": spec["max"],
                    "rules": [
                        {
                            "name": "http-concurrency",
                            "http": {"metadata": {"concurrentRequests": "10"}},
                        }
                    ],
                },
                "volumes": volumes,
            },
        },
    }


def read_env(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    for arg in ("--out", "--env-id", "--acr", "--identity-id", "--kv-uri", "--tag", "--location"):
        p.add_argument(arg, required=True)
    p.add_argument("--public-url", default="")
    p.add_argument("--settings", default=".env")
    p.add_argument("--only", nargs="*", default=None)
    p.add_argument(
        "--appinsights",
        action="store_true",
        help="wire the Key Vault secret appinsights-connection-string into every app",
    )
    a = p.parse_args()
    settings = read_env(Path(a.settings))
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for app, spec in APPS.items():
        if a.only and app not in a.only:
            continue
        (out / f"{app}.yaml").write_text(
            json.dumps(render(app, spec, a, settings), indent=1), encoding="utf-8"
        )
        print(app)


if __name__ == "__main__":
    main()
