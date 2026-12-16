"""analysis-mcp: static analysers exposed as MCP tools, returning Finding JSON.

Tools: run_semgrep, run_bandit, run_dependency_audit, run_secret_scan, run_linter,
run_all_analysers. Used by the Repo Scanner agent. Reads repositories from the
same workspace volume repo-mcp writes to (mounted read-only in containers).

Run locally:  python -m mcp_servers.analysis_mcp.server   (http://localhost:8102/mcp)
"""

from __future__ import annotations

from pathlib import Path

from mcp_servers.analysis_mcp import runners
from mcp_servers.repo_mcp.workspace import Workspace
from mcp_servers.server_base import build_server

INSTRUCTIONS = (
    "Runs deterministic static analysers on a repository already cloned by repo-mcp. "
    "Each tool returns normalised findings plus a status; a status other than 'ok' "
    "means the scan is incomplete and must not be treated as clean."
)


def _ready() -> dict[str, str]:
    """Every analyser is installed (a missing one would make every scan incomplete)."""
    out = {}
    for tool in ("semgrep", "bandit", "pip-audit", "gitleaks", "ruff"):
        try:
            runners._which(tool)
            out[tool] = "ok"
        except Exception as exc:  # noqa: BLE001 - reported, not raised
            out[tool] = str(exc)[:80]
    return out


mcp = build_server("analysis-mcp", INSTRUCTIONS, default_port=8102, ready_check=_ready)
_workspace: Workspace | None = None


def _repo(repo: str) -> Path:
    global _workspace
    if _workspace is None:
        _workspace = Workspace()
    return _workspace.repo_dir(repo)


@mcp.tool()
def run_semgrep(repo: str) -> dict:
    """Semgrep with the CodeGuardian Python security rules (injection, secrets, crypto...)."""
    return runners.run_semgrep(_repo(repo)).as_dict()


@mcp.tool()
def run_bandit(repo: str) -> dict:
    """Bandit Python security linter."""
    return runners.run_bandit(_repo(repo)).as_dict()


@mcp.tool()
def run_dependency_audit(repo: str) -> dict:
    """pip-audit on requirements files: known vulnerable package versions."""
    return runners.run_dependency_audit(_repo(repo)).as_dict()


@mcp.tool()
def run_secret_scan(repo: str) -> dict:
    """Gitleaks: credentials committed to the code (values are redacted)."""
    return runners.run_secret_scan(_repo(repo)).as_dict()


@mcp.tool()
def run_linter(repo: str) -> dict:
    """Ruff: likely bugs (mutable defaults, unclosed files, undefined names) and code smells."""
    return runners.run_linter(_repo(repo)).as_dict()


@mcp.tool()
def run_all_analysers(repo: str) -> dict:
    """All analysers, de-duplicated across tools. 'complete' is false if any tool failed."""
    return runners.run_all(_repo(repo))


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
