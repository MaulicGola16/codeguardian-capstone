"""What each agent gets: only the clients it needs (its scoped credentials)."""

from __future__ import annotations

from common.config import Settings, get_settings
from services.agents.skills import Runtime

# Which agents use the LLM, MCP tools (repo-mcp / analysis-mcp) and Cosmos memory.
USES_MODEL = {"scanner-agent", "validator-agent", "report-validator-agent"}
USES_MCP = {"scanner-agent", "validator-agent", "report-validator-agent"}
USES_MEMORY = {"validator-agent"}
USES_GITHUB = {"pr-gate-agent"}


def runtime_for(agent: str, settings: Settings | None = None) -> Runtime:
    s = settings or get_settings()
    rt = Runtime(settings=s)
    if agent in USES_MODEL:
        from services.scanner_agent.llm import chat_model

        rt.model_factory = lambda: chat_model(s)
    if agent in USES_MEMORY:
        from services.memory.store import memory_from_settings

        rt.memory_factory = lambda: memory_from_settings(s)
    if agent in USES_MCP:
        from services.scanner_agent.toolbox import Budget, McpToolbox

        async def toolbox():
            return await McpToolbox.connect(
                s.repo_mcp_url or "http://localhost:8101/mcp",
                s.analysis_mcp_url or "http://localhost:8102/mcp",
                Budget(
                    max_tool_calls=s.max_tool_calls,
                    seconds=s.scan_timeout_seconds,
                    max_tokens=s.max_tokens_per_scan,
                ),
            )

        rt.toolbox_factory = toolbox
    if agent in USES_GITHUB:
        from services.pr_gate_agent.publisher import McpGitHub

        rt.github_factory = lambda: McpGitHub(s.github_mcp_url or "http://localhost:8103/mcp")
    return rt
