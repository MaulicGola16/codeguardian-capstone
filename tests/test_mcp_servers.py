"""Call the MCP servers' tools the way an agent would, in process."""

import asyncio
import json
import shutil
from pathlib import Path

import pytest

from mcp_servers.analysis_mcp import server as analysis_server
from mcp_servers.github_mcp import server as github_server
from mcp_servers.repo_mcp import server as repo_server
from mcp_servers.repo_mcp.workspace import Workspace

EVALUATION = Path(__file__).resolve().parents[1] / "evaluation"


def _tool_names(server) -> set[str]:
    return {t.name for t in asyncio.run(server.mcp.list_tools())}


def _call(server, name, args):
    result = asyncio.run(server.mcp.call_tool(name, args))
    # FastMCP returns (content blocks, structured result) for typed tools.
    content, structured = result if isinstance(result, tuple) else (result, None)
    if structured is not None:
        return structured.get("result", structured)
    return json.loads(content[0].text)


def test_tool_lists_match_the_design():
    assert _tool_names(repo_server) == {
        "clone_repo",
        "import_local_repo",
        "list_files",
        "read_file",
        "search_code",
        "get_file_hash",
    }
    assert _tool_names(analysis_server) == {
        "run_semgrep",
        "run_bandit",
        "run_dependency_audit",
        "run_secret_scan",
        "run_linter",
        "run_all_analysers",
    }
    assert _tool_names(github_server) == {
        "get_auth_mode",
        "create_commit_status",
        "get_pr",
        "get_pr_files",
        "get_pr_diff",
        "create_check_run",
        "update_check_run",
        "submit_review",
        "post_comment",
    }


@pytest.fixture
def shared_workspace(tmp_path, monkeypatch):
    ws = Workspace(root=tmp_path / "work", local_import_root=EVALUATION)
    monkeypatch.setattr(repo_server, "_workspace", ws)
    monkeypatch.setattr(analysis_server, "_workspace", ws)
    return ws


def test_repo_tools_through_mcp(shared_workspace):
    _call(repo_server, "import_local_repo", {"source": "seeded_repo", "repo_id": "seeded"})
    files = _call(repo_server, "list_files", {"repo": "seeded"})
    assert "shop/db.py" in files
    text = _call(
        repo_server,
        "read_file",
        {"repo": "seeded", "path": "shop/sessions.py", "start": 10, "end": 10},
    )
    assert text == "10:     return pickle.loads(data)"


def test_path_traversal_is_an_error_through_mcp(shared_workspace):
    _call(repo_server, "import_local_repo", {"source": "seeded_repo", "repo_id": "seeded"})
    with pytest.raises(Exception, match="outside"):
        _call(repo_server, "read_file", {"repo": "seeded", "path": "../../secret"})


@pytest.mark.skipif(
    shutil.which("ruff") is None and not (Path(".venv") / "Scripts" / "ruff.exe").exists(),
    reason="ruff not installed",
)
def test_linter_tool_returns_findings(shared_workspace):
    _call(repo_server, "import_local_repo", {"source": "seeded_repo", "repo_id": "seeded"})
    result = _call(analysis_server, "run_linter", {"repo": "seeded"})
    assert result["status"] == "ok"
    assert {"B006", "F401", "E711"} <= {f["rule_id"] for f in result["findings"]}
