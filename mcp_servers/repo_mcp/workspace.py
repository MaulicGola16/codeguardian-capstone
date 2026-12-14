"""Sandboxed repository workspace behind repo-mcp.

Every path an agent sends is resolved and must stay inside the workspace root,
so neither a crafted path ("../../etc/passwd") nor a symlink planted in a
scanned repository can reach other files. Repository code is never executed.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import shutil
import subprocess  # nosec B404 - git is called with fixed argument lists, never a shell
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

MAX_LIST = 5000
MAX_READ_LINES = 500
MAX_FILE_BYTES = 2_000_000
MAX_SEARCH_RESULTS = 200
MAX_QUERY_LENGTH = 200
CLONE_TIMEOUT_SECONDS = 300

_REPO_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".tox"}


class WorkspaceError(ValueError):
    """Raised for anything an agent is not allowed to do. Safe to show to the agent."""


def default_root() -> Path:
    return Path(os.environ.get("CG_WORK_ROOT", Path(tempfile.gettempdir()) / "codeguardian-work"))


def allowed_git_hosts() -> set[str]:
    return {
        h.strip().lower()
        for h in os.environ.get("CG_ALLOWED_GIT_HOSTS", "github.com").split(",")
        if h.strip()
    }


@dataclass(frozen=True)
class CloneResult:
    repo_id: str
    commit: str
    file_count: int


class Workspace:
    def __init__(self, root: Path | None = None, local_import_root: Path | None = None) -> None:
        self.root = (root or default_root()).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        env_import = os.environ.get("CG_LOCAL_IMPORT_ROOT")
        chosen = local_import_root or (Path(env_import) if env_import else None)
        self.local_import_root = chosen.resolve() if chosen else None

    # ----- path safety -------------------------------------------------------------------

    @staticmethod
    def _inside(base: Path, candidate: Path) -> bool:
        return candidate == base or base in candidate.parents

    def _safe(self, base: Path, relative: str) -> Path:
        rel = relative.replace("\\", "/")
        pure = PurePosixPath(rel)
        if pure.is_absolute() or re.match(r"^[A-Za-z]:", rel) or ".." in pure.parts:
            raise WorkspaceError("Path outside workspace")
        resolved = (base / pure).resolve()
        if not self._inside(base, resolved):
            raise WorkspaceError("Path outside workspace")
        return resolved

    def repo_dir(self, repo_id: str, *, must_exist: bool = True) -> Path:
        if not _REPO_ID_RE.match(repo_id or ""):
            raise WorkspaceError("Invalid repo id: use letters, digits, '.', '_' or '-'")
        path = self._safe(self.root, repo_id)
        if must_exist and not path.is_dir():
            raise WorkspaceError(f"Unknown repo '{repo_id}': clone or import it first")
        return path

    # ----- getting code into the workspace ------------------------------------------------

    def clone_repo(
        self, url: str, ref: str | None = None, repo_id: str | None = None
    ) -> CloneResult:
        """Shallow-clone an https repository from an allowed host."""
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or host not in allowed_git_hosts() or parsed.username:
            raise WorkspaceError(f"Only https URLs on {sorted(allowed_git_hosts())} may be cloned")
        if ref is not None and not _REF_RE.match(ref):
            raise WorkspaceError("Invalid branch or tag name")
        if repo_id is None:
            name = PurePosixPath(parsed.path).name.removesuffix(".git") or "repo"
            digest = hashlib.sha256(f"{url}@{ref}".encode()).hexdigest()[:8]
            repo_id = re.sub(r"[^A-Za-z0-9._-]", "-", name)[:80] + "-" + digest
        dest = self.repo_dir(repo_id, must_exist=False)
        if dest.exists():
            shutil.rmtree(dest)

        git = shutil.which("git")
        if not git:
            raise WorkspaceError("git is not installed on this server")
        cmd = [git, "-c", "protocol.file.allow=never", "clone", "--depth", "1", "--no-tags"]
        if ref:
            cmd += ["--branch", ref]
        cmd += ["--", url, str(dest)]
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
        proc = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv, validated URL and ref
            cmd, capture_output=True, text=True, timeout=CLONE_TIMEOUT_SECONDS, env=env
        )
        if proc.returncode != 0:
            shutil.rmtree(dest, ignore_errors=True)
            raise WorkspaceError(f"git clone failed: {proc.stderr.strip()[-500:]}")
        commit = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv
            [git, "-C", str(dest), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout.strip()
        return CloneResult(repo_id, commit, len(self.list_files(repo_id, "**/*")))

    def import_local_repo(self, source: str, repo_id: str) -> CloneResult:
        """Copy a local folder in (local runs and evaluation only).

        Disabled unless CG_LOCAL_IMPORT_ROOT is set, and the source must sit inside it.
        """
        if self.local_import_root is None:
            raise WorkspaceError("Local import is disabled on this server")
        src = self._safe(self.local_import_root, source)
        if not src.is_dir():
            raise WorkspaceError(f"No such folder under the import root: {source}")
        dest = self.repo_dir(repo_id, must_exist=False)
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(src, dest, symlinks=True, ignore=shutil.ignore_patterns(*_SKIP_DIRS))
        return CloneResult(repo_id, "local", len(self.list_files(repo_id, "**/*")))

    # ----- reading ------------------------------------------------------------------------

    def _iter_files(self, base: Path):
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for name in sorted(filenames):
                path = Path(dirpath) / name
                if path.is_symlink():
                    target = path.resolve()
                    if not self._inside(base, target):
                        continue  # never follow a link out of the repository
                yield path

    def list_files(
        self, repo_id: str, pattern: str = "**/*.py", limit: int = MAX_LIST
    ) -> list[str]:
        """Files whose repo-relative path matches a glob such as '**/*.py' or 'src/*'."""
        if ".." in PurePosixPath(pattern).parts or pattern.startswith("/"):
            raise WorkspaceError("Pattern may not leave the repository")
        base = self.repo_dir(repo_id)
        limit = max(1, min(limit, MAX_LIST))
        bare = pattern.removeprefix("**/")
        out: list[str] = []
        for path in self._iter_files(base):
            rel = path.relative_to(base).as_posix()
            if fnmatch.fnmatchcase(rel, pattern) or (
                pattern.startswith("**/") and fnmatch.fnmatchcase(rel, bare)
            ):
                out.append(rel)
                if len(out) >= limit:
                    break
        return out

    def _read_text(self, base: Path, path: str) -> tuple[Path, str]:
        target = self._safe(base, path)
        if not target.is_file():
            raise WorkspaceError(f"No such file: {path}")
        if target.stat().st_size > MAX_FILE_BYTES:
            raise WorkspaceError(f"File too large to read: {path}")
        return target, target.read_text(encoding="utf-8", errors="replace")

    def read_file(self, repo_id: str, path: str, start: int = 1, end: int = 200) -> str:
        """Lines start..end (1-based, inclusive), each prefixed with its line number."""
        if start < 1 or end < start:
            raise WorkspaceError("Need 1 <= start <= end")
        end = min(end, start + MAX_READ_LINES - 1)
        _, text = self._read_text(self.repo_dir(repo_id), path)
        lines = text.splitlines()
        return "\n".join(f"{n}: {lines[n - 1]}" for n in range(start, min(end, len(lines)) + 1))

    def file_info(self, repo_id: str, path: str) -> dict[str, object]:
        """sha256, size and line count: lets validators check that a cited line exists."""
        target, text = self._read_text(self.repo_dir(repo_id), path)
        return {
            "path": target.relative_to(self.repo_dir(repo_id)).as_posix(),
            "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
            "bytes": target.stat().st_size,
            "lines": len(text.splitlines()),
        }

    def search_code(
        self,
        repo_id: str,
        query: str,
        pattern: str = "**/*",
        regex: bool = False,
        max_results: int = 100,
    ) -> list[dict[str, object]]:
        """Find lines containing a literal string (or a regex when regex=True)."""
        if not query or len(query) > MAX_QUERY_LENGTH:
            raise WorkspaceError(f"Query must be 1-{MAX_QUERY_LENGTH} characters")
        try:
            matcher = re.compile(query if regex else re.escape(query))
        except re.error as exc:
            raise WorkspaceError(f"Bad regex: {exc}") from exc
        base = self.repo_dir(repo_id)
        max_results = max(1, min(max_results, MAX_SEARCH_RESULTS))
        hits: list[dict[str, object]] = []
        for rel in self.list_files(repo_id, pattern):
            path = base / rel
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            data = path.read_bytes()
            if b"\0" in data[:8192]:
                continue  # binary
            for n, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
                if matcher.search(line):
                    hits.append({"file": rel, "line": n, "text": line[:300]})
                    if len(hits) >= max_results:
                        return hits
        return hits

    def line_range(self, repo_id: str, path: str, start: int, end: int) -> str:
        """Raw text of lines start..end, no numbers. Used for exact-evidence checks."""
        _, text = self._read_text(self.repo_dir(repo_id), path)
        lines = text.splitlines()
        return "\n".join(lines[start - 1 : end])
