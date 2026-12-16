"""Readiness checks behind each service's /ready endpoint (v1.1 Phase 15).

/health says "the process is alive"; /ready says "it can do its job": its external
dependencies answer. Each check is a short, read-only request with a timeout; results
carry only a status and a short reason, never keys or response bodies.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable

import httpx

from common.config import Settings

TIMEOUT = 5.0
Check = Callable[[], Awaitable[None]]


async def _get(url: str, headers: dict | None = None) -> None:
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        r = await client.get(url, headers=headers or {})
    if r.status_code >= 400:
        raise RuntimeError(f"HTTP {r.status_code}")


def openai_check(s: Settings) -> Check | None:
    if not s.aoai_endpoint:
        return None
    from rag.azure_clients import openai_base_url

    async def check() -> None:
        headers = {}
        if s.aoai_api_key is not None:
            headers["api-key"] = s.aoai_api_key.get_secret_value()
        await _get(openai_base_url(s.aoai_endpoint).rstrip("/") + "/models", headers)

    return check


def search_check(s: Settings) -> Check | None:
    if not s.search_endpoint:
        return None

    async def check() -> None:
        headers = {}
        if s.search_api_key is not None:
            headers["api-key"] = s.search_api_key.get_secret_value()
        url = f"{s.search_endpoint.rstrip('/')}/indexes/{s.search_index}?api-version=2024-07-01"
        await _get(url, headers)

    return check


def cosmos_check(s: Settings) -> Check | None:
    if not s.cosmos_endpoint:
        return None

    async def check() -> None:
        def read() -> None:
            from azure.cosmos import CosmosClient

            key = s.cosmos_key.get_secret_value() if s.cosmos_key is not None else None
            CosmosClient(s.cosmos_endpoint, key).get_database_client(s.cosmos_db).read()

        await asyncio.wait_for(asyncio.to_thread(read), TIMEOUT * 2)

    return check


def health_check(base_url: str | None) -> Check | None:
    """Another service's /health (MCP server URL ending in /mcp, or an agent URL)."""
    if not base_url:
        return None
    root = base_url.rstrip("/").removesuffix("/mcp")

    async def check() -> None:
        await _get(root + "/health")

    return check


async def run_checks(checks: dict[str, Check | None]) -> tuple[bool, dict]:
    """Run the configured checks in parallel; (all ok, {name: {status, ms, reason}})."""

    async def one(fn: Check) -> dict:
        started = time.monotonic()
        try:
            await asyncio.wait_for(fn(), TIMEOUT * 2)
            return {"status": "ok", "ms": round((time.monotonic() - started) * 1000)}
        except Exception as exc:  # noqa: BLE001 - reported, not raised
            return {"status": "fail", "reason": f"{type(exc).__name__}: {str(exc)[:120]}"}

    active = {name: fn for name, fn in checks.items() if fn is not None}
    outcomes = await asyncio.gather(*(one(f) for f in active.values()))
    results = dict(zip(active, outcomes, strict=True))
    return all(r["status"] == "ok" for r in results.values()), results


def agent_checks(agent: str, s: Settings) -> dict[str, Check | None]:
    """What each agent depends on."""
    llm = {"azure_openai": openai_check(s)}
    if agent == "scanner-agent":
        return {
            **llm,
            "ai_search": search_check(s),
            "repo_mcp": health_check(s.repo_mcp_url),
            "analysis_mcp": health_check(s.analysis_mcp_url),
        }
    if agent == "validator-agent":
        return {
            **llm,
            "ai_search": search_check(s),
            "repo_mcp": health_check(s.repo_mcp_url),
            "cosmos_db": cosmos_check(s),
        }
    if agent == "report-validator-agent":
        return {**llm, "repo_mcp": health_check(s.repo_mcp_url)}
    if agent == "pr-gate-agent":
        return {"github_mcp": health_check(s.github_mcp_url)}
    return {}


__all__ = [
    "agent_checks",
    "cosmos_check",
    "health_check",
    "openai_check",
    "run_checks",
    "search_check",
]
