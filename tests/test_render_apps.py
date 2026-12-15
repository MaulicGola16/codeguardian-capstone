"""Container Apps definitions rendered for deploy.sh (Phase 12, 13)."""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "render_apps", Path(__file__).resolve().parents[1] / "infra" / "render_apps.py"
)
render_apps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render_apps)


def args(**kw) -> argparse.Namespace:
    base = {
        "env_id": "/env",
        "acr": "acrx",
        "identity_id": "/id",
        "kv_uri": "https://kv.vault.azure.net/",
        "tag": "abc",
        "location": "eastus",
        "public_url": "",
        "appinsights": False,
    }
    return argparse.Namespace(**{**base, **kw})


def rendered(appinsights: bool) -> dict[str, dict]:
    a = args(appinsights=appinsights)
    return {app: render_apps.render(app, s, a, {}) for app, s in render_apps.APPS.items()}


def env_names(app: dict) -> set[str]:
    return {e["name"] for e in app["properties"]["template"]["containers"][0]["env"]}


def test_only_orchestrator_is_external():
    apps = rendered(False)
    external = [
        n for n, a in apps.items() if a["properties"]["configuration"]["ingress"]["external"]
    ]
    assert external == ["orchestrator"]


def test_appinsights_secret_only_when_asked_then_for_every_app():
    without = rendered(False)
    assert all(
        "APPLICATIONINSIGHTS_CONNECTION_STRING" not in env_names(a) for a in without.values()
    )

    with_ai = rendered(True)
    wired = {
        n for n, a in with_ai.items() if "APPLICATIONINSIGHTS_CONNECTION_STRING" in env_names(a)
    }
    assert wired == set(render_apps.APPS)  # orchestrator, 5 agents and 3 MCP servers
    secrets = {s["name"] for s in with_ai["orchestrator"]["properties"]["configuration"]["secrets"]}
    assert "appinsights-connection-string" in secrets
