"""Tools the scanner uses, behind one budgeted interface.

``McpToolbox`` loads the repo-mcp and analysis-mcp tools into LangChain with
langchain-mcp-adapters and adds the Phase 4 RAG tool. Every call goes through a
``Budget`` that enforces the run's tool-call limit and time budget.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from rag.retrieve import Passage


class BudgetExceeded(RuntimeError):
    """The run hit its tool-call limit or time budget."""


class ToolError(RuntimeError):
    """An MCP tool returned an error."""


@dataclass
class Budget:
    max_tool_calls: int
    seconds: float
    max_tokens: int | None = None  # LLM tokens (input + output) this budget may spend
    tool_calls: int = 0
    llm_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    started: float = field(default_factory=time.monotonic)

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.started

    @property
    def remaining_seconds(self) -> float:
        return self.seconds - self.elapsed

    def check_time(self) -> None:
        if self.remaining_seconds <= 0:
            raise BudgetExceeded(f"time budget of {self.seconds:.0f}s used up")

    def spend_tool_call(self) -> None:
        self.check_time()
        if self.tool_calls >= self.max_tool_calls:
            raise BudgetExceeded(f"tool-call limit of {self.max_tool_calls} reached")
        self.tool_calls += 1

    @property
    def tokens(self) -> int:
        return self.input_tokens + self.output_tokens

    def spend_llm_call(self) -> None:
        self.check_time()
        if self.max_tokens is not None and self.tokens >= self.max_tokens:
            raise BudgetExceeded(f"token budget of {self.max_tokens} used up")
        self.llm_calls += 1

    def record_usage(self, message) -> None:
        """Add the token usage a LangChain chat model reported for one call."""
        usage = getattr(message, "usage_metadata", None) or {}
        self.input_tokens += int(usage.get("input_tokens") or 0)
        self.output_tokens += int(usage.get("output_tokens") or 0)

    def usage(self) -> dict:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "llm_calls": self.llm_calls,
            "tool_calls": self.tool_calls,
        }


class Toolbox(Protocol):
    budget: Budget

    async def list_files(self, repo: str, pattern: str = "**/*") -> list[str]: ...
    async def read_file(self, repo: str, path: str, start: int, end: int) -> str: ...
    async def search_code(self, repo: str, query: str, regex: bool = False) -> list[dict]: ...
    async def run_all_analysers(self, repo: str) -> dict: ...
    async def knowledge_search(
        self, query: str, language: str | None = None, k: int = 4
    ) -> list[Passage]: ...


def _unwrap(message) -> Any:
    """Return the structured result of an MCP ToolMessage, raising on tool errors."""
    if getattr(message, "status", "success") == "error":
        text = message.content
        if isinstance(text, list):
            text = " ".join(b.get("text", "") for b in text if isinstance(b, dict))
        raise ToolError(str(text)[:500])
    artifact = getattr(message, "artifact", None) or {}
    structured = artifact.get("structured_content") if isinstance(artifact, dict) else None
    if structured is None:
        # dict results may arrive only as JSON text content
        blocks = message.content if isinstance(message.content, list) else [message.content]
        texts = [b.get("text", "") if isinstance(b, dict) else str(b) for b in blocks]
        if len(texts) == 1:
            try:
                return json.loads(texts[0])
            except json.JSONDecodeError:
                return texts[0]
        raise ToolError("MCP tool returned no structured content")
    if isinstance(structured, dict) and set(structured) == {"result"}:
        return structured["result"]
    return structured


class McpToolbox:
    """Toolbox backed by MCP servers (through LangChain) and the RAG retriever."""

    def __init__(self, tools: dict[str, Any], budget: Budget, retriever=None):
        missing = {"list_files", "read_file", "search_code", "run_all_analysers"} - set(tools)
        if missing:
            raise ValueError(f"MCP tools not available: {sorted(missing)}")
        self._tools = tools
        self.budget = budget
        self._retriever = retriever
        self._call_id = 0

    @classmethod
    async def connect(
        cls, repo_mcp_url: str, analysis_mcp_url: str, budget: Budget, retriever=None
    ) -> McpToolbox:
        from langchain_mcp_adapters.client import MultiServerMCPClient

        client = MultiServerMCPClient(
            {
                "repo": {"url": repo_mcp_url, "transport": "streamable_http"},
                "analysis": {"url": analysis_mcp_url, "transport": "streamable_http"},
            }
        )
        tools = {t.name: t for t in await client.get_tools()}
        return cls(tools, budget, retriever)

    async def call(self, name: str, args: dict) -> Any:
        self.budget.spend_tool_call()
        self._call_id += 1
        message = await self._tools[name].ainvoke(
            {"type": "tool_call", "id": f"cg-{self._call_id}", "name": name, "args": args}
        )
        return _unwrap(message)

    async def import_local_repo(self, source: str, repo_id: str) -> dict:
        return await self.call("import_local_repo", {"source": source, "repo_id": repo_id})

    async def clone_repo(self, url: str, ref: str | None, repo_id: str | None) -> dict:
        return await self.call("clone_repo", {"url": url, "ref": ref, "repo_id": repo_id})

    async def list_files(self, repo: str, pattern: str = "**/*") -> list[str]:
        return await self.call("list_files", {"repo": repo, "pattern": pattern, "limit": 5000})

    async def read_file(self, repo: str, path: str, start: int, end: int) -> str:
        return await self.call(
            "read_file", {"repo": repo, "path": path, "start": start, "end": end}
        )

    async def search_code(self, repo: str, query: str, regex: bool = False) -> list[dict]:
        return await self.call(
            "search_code", {"repo": repo, "query": query, "regex": regex, "max_results": 30}
        )

    async def file_info(self, repo: str, path: str) -> dict:
        """sha256, size and line count of a file (raises ToolError if it does not exist)."""
        return await self.call("get_file_hash", {"repo": repo, "path": path})

    async def run_all_analysers(self, repo: str) -> dict:
        return await self.call("run_all_analysers", {"repo": repo})

    async def knowledge_search(
        self, query: str, language: str | None = None, k: int = 4
    ) -> list[Passage]:
        import asyncio

        from rag.retrieve import default_retriever

        self.budget.spend_tool_call()
        retriever = self._retriever or default_retriever()
        return await asyncio.to_thread(retriever.retrieve, query, language, k)
