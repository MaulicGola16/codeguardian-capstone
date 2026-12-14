import os
from pathlib import Path

import pytest

from mcp_servers.repo_mcp.workspace import Workspace, WorkspaceError

SEEDED = Path(__file__).resolve().parents[1] / "evaluation"


@pytest.fixture
def ws(tmp_path):
    w = Workspace(root=tmp_path / "work", local_import_root=SEEDED)
    w.import_local_repo("seeded_repo", "seeded")
    return w


def test_import_and_list(ws):
    files = ws.list_files("seeded")
    assert "shop/db.py" in files and "shop/settings.py" in files
    assert all(f.endswith(".py") for f in files)
    assert "requirements.txt" in ws.list_files("seeded", "*.txt")
    assert ws.list_files("seeded", "shop/c*.py") == ["shop/cart.py"]


def test_read_file_numbers_lines_and_caps_range(ws):
    text = ws.read_file("seeded", "shop/ops.py", 9, 10)
    assert text.splitlines()[0].startswith("9: def ping_host")
    assert text.splitlines()[1].startswith("10:     result = subprocess.run(")
    many = ws.read_file("seeded", "shop/cart.py", 1, 10_000)
    assert len(many.splitlines()) <= 500


@pytest.mark.parametrize(
    "path", ["../../etc/passwd", "/etc/passwd", "C:/Windows/win.ini", "shop/../../outside.txt"]
)
def test_paths_outside_workspace_rejected(ws, path):
    with pytest.raises(WorkspaceError, match="outside"):
        ws.read_file("seeded", path)


@pytest.mark.parametrize("repo_id", ["../work", "..", "a/b", "", "-rf"])
def test_bad_repo_ids_rejected(ws, repo_id):
    with pytest.raises(WorkspaceError):
        ws.list_files(repo_id)


def test_glob_pattern_cannot_escape(ws):
    with pytest.raises(WorkspaceError):
        ws.list_files("seeded", "../**/*")


def test_symlink_out_of_repo_is_not_followed(ws, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("top secret")
    link = ws.repo_dir("seeded") / "shop" / "leak.txt"
    try:
        os.symlink(secret, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks need extra privileges on this machine")
    assert "shop/leak.txt" not in ws.list_files("seeded", "**/*")
    with pytest.raises(WorkspaceError):
        ws.read_file("seeded", "shop/leak.txt")


def test_search_literal_and_regex(ws):
    hits = ws.search_code("seeded", "pickle.loads")
    assert hits == [
        {"file": "shop/sessions.py", "line": 10, "text": "    return pickle.loads(data)"}
    ]
    regex_hits = ws.search_code("seeded", r"os\.system\(", regex=True)
    assert regex_hits[0]["file"] == "shop/ops.py"
    with pytest.raises(WorkspaceError):
        ws.search_code("seeded", "(unclosed", regex=True)
    with pytest.raises(WorkspaceError):
        ws.search_code("seeded", "x" * 201)


def test_file_info_and_line_range(ws):
    info = ws.file_info("seeded", "shop/sessions.py")
    assert info["lines"] == 14 and len(info["sha256"]) == 64
    assert ws.line_range("seeded", "shop/sessions.py", 10, 10) == "    return pickle.loads(data)"


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc",
        "http://github.com/a/b",
        "git@github.com:a/b.git",
        "https://evil.example.com/a/b",
        "https://user:pass@github.com/a/b",
        "--upload-pack=touch /tmp/x",
    ],
)
def test_clone_rejects_unsafe_urls(ws, url):
    with pytest.raises(WorkspaceError):
        ws.clone_repo(url)


def test_clone_rejects_option_like_refs(ws):
    with pytest.raises(WorkspaceError):
        ws.clone_repo("https://github.com/a/b", ref="--upload-pack=x")


def test_local_import_is_off_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("CG_LOCAL_IMPORT_ROOT", raising=False)
    with pytest.raises(WorkspaceError, match="disabled"):
        Workspace(root=tmp_path).import_local_repo("seeded_repo", "x")


def test_local_import_cannot_leave_its_root(tmp_path):
    w = Workspace(root=tmp_path / "w", local_import_root=SEEDED)
    with pytest.raises(WorkspaceError):
        w.import_local_repo("../tests", "x")
