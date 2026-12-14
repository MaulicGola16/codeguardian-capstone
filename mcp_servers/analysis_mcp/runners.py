"""Run each static analyser on a repository folder and normalise its output.

Safety: analysers only read files. No tool here imports, installs or executes the
scanned code. pip-audit is always run with --no-deps --disable-pip, which audits
the pinned versions without installing anything (installing would run setup.py).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404 - fixed argument lists only, never a shell
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from common.logging import get_logger
from common.models import Finding
from mcp_servers.analysis_mcp import normalisers as norm

log = get_logger(__name__)

RULES_DIR = Path(__file__).with_name("rules")
EXCLUDES = [".git", ".venv", "venv", "node_modules", "__pycache__"]


def _timeout() -> int:
    return int(os.environ.get("CG_TOOL_TIMEOUT", "300"))


class ToolUnavailable(RuntimeError):
    pass


@dataclass
class ToolRun:
    tool: str
    status: str  # ok | unavailable | error
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    seconds: float = 0.0

    def as_dict(self) -> dict:
        return {
            "tool": self.tool,
            "status": self.status,
            "error": self.error,
            "seconds": round(self.seconds, 2),
            "findings": [f.model_dump(mode="json") for f in self.findings],
        }


def _which(name: str) -> str:
    # Look next to the running interpreter first (a virtualenv's Scripts or bin folder).
    search = os.pathsep.join([str(Path(sys.executable).parent), os.environ.get("PATH", "")])
    found = shutil.which(name, path=search)
    if not found:
        raise ToolUnavailable(f"{name} is not installed")
    return found


def _run(argv: list[str], cwd: Path, ok_codes: tuple[int, ...] = (0,)) -> str:
    argv = [_which(argv[0]), *argv[1:]]
    env = {**os.environ, "PYTHONUTF8": "1", "SEMGREP_SEND_METRICS": "off"}
    proc = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv, no shell
        argv, cwd=cwd, capture_output=True, text=True, encoding="utf-8", timeout=_timeout(), env=env
    )
    if proc.returncode not in ok_codes or (proc.returncode != 0 and not proc.stdout.strip()):
        raise RuntimeError(f"exit {proc.returncode}: {proc.stderr.strip()[-800:]}")
    return proc.stdout


def _timed(tool: str, fn: Callable[[], list[Finding]]) -> ToolRun:
    started = time.perf_counter()
    try:
        findings = fn()
        run = ToolRun(tool, "ok", findings)
    except ToolUnavailable as exc:
        run = ToolRun(tool, "unavailable", error=str(exc))
    except subprocess.TimeoutExpired:
        run = ToolRun(tool, "error", error=f"timed out after {_timeout()}s")
    except Exception as exc:  # noqa: BLE001 - one tool failing must not stop the others
        run = ToolRun(tool, "error", error=str(exc)[:1000])
    run.seconds = time.perf_counter() - started
    log.info(
        "analyser finished",
        extra={
            "tool": tool,
            "status": run.status,
            "findings": len(run.findings),
            "seconds": run.seconds,
        },
    )
    return run


def run_semgrep(root: Path) -> ToolRun:
    root = root.resolve()

    def go() -> list[Finding]:
        config = os.environ.get("SEMGREP_CONFIG") or str(RULES_DIR)
        argv = [
            "semgrep",
            "scan",
            "--config",
            config,
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            "--timeout",
            "30",
        ]
        for d in EXCLUDES:
            argv += ["--exclude", d]
        out = _run([*argv, "."], root, ok_codes=(0, 1))
        return norm.from_semgrep(json.loads(out), norm.SourceReader(root))

    return _timed("semgrep", go)


def run_bandit(root: Path) -> ToolRun:
    root = root.resolve()

    def go() -> list[Finding]:
        out = _run(
            [
                "bandit",
                "-r",
                ".",
                "-f",
                "json",
                "-q",
                "--exit-zero",
                "-x",
                ",".join(f"./{d}" for d in EXCLUDES),
            ],
            root,
        )
        return norm.from_bandit(json.loads(out), norm.SourceReader(root))

    return _timed("bandit", go)


def run_linter(root: Path) -> ToolRun:
    root = root.resolve()

    def go() -> list[Finding]:
        argv = [
            "ruff",
            "check",
            "--isolated",
            "--no-cache",
            "--output-format",
            "json",
            "--select",
            norm.RUFF_SELECT,
            "--config",
            "lint.mccabe.max-complexity = 5",
            "--exclude",
            ",".join(EXCLUDES),
            ".",
        ]
        out = _run(argv, root, ok_codes=(0, 1))
        return norm.from_ruff(json.loads(out or "[]"), norm.SourceReader(root))

    return _timed("ruff", go)


def _requirement_files(root: Path) -> list[Path]:
    files = sorted(root.glob("requirements*.txt")) + sorted(root.glob("*/requirements*.txt"))
    return [f for f in files if not any(part in EXCLUDES for part in f.parts)][:10]


def run_dependency_audit(root: Path) -> ToolRun:
    root = root.resolve()

    def go() -> list[Finding]:
        reader = norm.SourceReader(root)
        findings: list[Finding] = []
        for req in _requirement_files(root):
            out = _run(
                [
                    "pip-audit",
                    "-r",
                    str(req),
                    "--no-deps",
                    "--disable-pip",
                    "-f",
                    "json",
                    "--progress-spinner",
                    "off",
                ],
                root,
                ok_codes=(0, 1),
            )
            findings += norm.from_pip_audit(json.loads(out), reader, str(req))
        return findings

    return _timed("pip-audit", go)


def run_secret_scan(root: Path) -> ToolRun:
    root = root.resolve()

    def go() -> list[Finding]:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "gitleaks.json"
            _run(
                [
                    "gitleaks",
                    "dir",
                    ".",
                    "--report-format",
                    "json",
                    "--report-path",
                    str(report),
                    "--no-banner",
                    "--redact",
                    "--exit-code",
                    "0",
                ],
                root,
            )
            data = json.loads(report.read_text(encoding="utf-8") or "[]")
        return norm.from_gitleaks(data, norm.SourceReader(root))

    return _timed("gitleaks", go)


ALL_RUNNERS: dict[str, Callable[[Path], ToolRun]] = {
    "semgrep": run_semgrep,
    "bandit": run_bandit,
    "pip-audit": run_dependency_audit,
    "gitleaks": run_secret_scan,
    "ruff": run_linter,
}


def run_all(root: Path) -> dict:
    """Every analyser, then cross-tool de-duplication. Tool failures are reported, not hidden."""
    runs = [runner(root) for runner in ALL_RUNNERS.values()]
    findings = norm.dedupe(f for r in runs for f in r.findings)
    return {
        "findings": [f.model_dump(mode="json") for f in findings],
        "tools": [
            {k: v for k, v in r.as_dict().items() if k != "findings"}
            | {"findings": len(r.findings)}
            for r in runs
        ],
        "complete": all(r.status == "ok" for r in runs),
    }
