"""Planning helpers: which files to scan and in what order.

The scanner inventories the repository, keeps source files, and ranks them by risk so
the LLM budget goes to code that touches authentication, databases, file handling,
crypto, deserialisation and process execution first. Static findings raise a file's rank.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from common.models import Finding

LANGUAGES = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
}

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "site-packages",
    "dist",
    "build",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    "vendor",
    "third_party",
}

# Path keywords that suggest security-sensitive code (weight per keyword).
PATH_SIGNALS = {
    "auth": 3,
    "login": 3,
    "password": 3,  # nosec B105 - path keyword weight, not a credential
    "session": 3,
    "token": 2,  # nosec B105 - path keyword weight, not a credential
    "crypto": 3,
    "secret": 3,  # nosec B105 - path keyword weight, not a credential
    "security": 2,
    "db": 2,
    "database": 2,
    "sql": 3,
    "query": 2,
    "model": 1,
    "upload": 3,
    "file": 1,
    "admin": 2,
    "ops": 2,
    "exec": 3,
    "shell": 3,
    "command": 2,
    "settings": 2,
    "config": 2,
    "api": 1,
    "view": 1,
    "route": 1,
    "handler": 1,
    "payment": 2,
    "report": 1,
}

# Content signals: (reason, weight, regex). Each is one repo-wide search_code call, and
# patterns are matched line by line, so they stay simple.
CONTENT_SIGNALS: list[tuple[str, int, str]] = [
    ("database", 3, r"\.execute(many)?\(|cursor\(|\bSELECT\b|\bINSERT INTO\b"),
    ("process", 4, r"\bsubprocess\b|os\.system|os\.popen|child_process|execSync"),
    ("deserialise", 4, r"\bpickle\b|\bmarshal\b|yaml\.load|\bshelve\b|unserialize"),
    ("crypto", 3, r"\bhashlib\b|\bmd5\b|\bsha1\b|createHash|\bCrypto\b"),
    ("dynamic-code", 4, r"\beval\(|\bexec\(|new Function\("),
    ("secrets", 3, r"(?i)(password|secret|api_?key|token)\w*\s*[:=]\s*['\"]"),
    ("user-input", 2, r"\brequest\.|req\.(body|query|params)|\binput\("),
    ("html", 3, r"render_template_string|innerHTML|dangerouslySetInnerHTML|\|safe"),
    ("files", 1, r"\bopen\(|readFile|writeFile|send_file|os\.path\.join"),
    ("network", 1, r"requests\.(get|post)|urlopen|fetch\("),
    ("error-handling", 1, r"except\s*:|except Exception"),
]

SEVERITY_WEIGHT = {"critical": 6, "major": 4, "minor": 2, "info": 1}


@dataclass
class RankedFile:
    path: str
    language: str
    score: int = 0
    reasons: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"path": self.path, "score": self.score, "reasons": self.reasons}


def language_of(path: str) -> str | None:
    return LANGUAGES.get(PurePosixPath(path).suffix.lower())


def source_files(paths: list[str], deny: tuple[str, ...] | None = None) -> list[str]:
    """Source files the LLM can review, excluding vendored and generated folders and files
    on the LLM deny-list (secrets, keys, customer data: common/denylist.py)."""
    from common.denylist import configured, is_denied

    deny = configured() if deny is None else deny
    out = []
    for path in paths:
        parts = PurePosixPath(path).parts
        if any(p in SKIP_DIRS for p in parts[:-1]) or is_denied(path, deny):
            continue
        if language_of(path) and not path.endswith((".min.js", ".d.ts")):
            out.append(path)
    return sorted(out)


def rank_files(
    paths: list[str],
    signals: dict[str, set[str]],
    static_findings: list[Finding],
) -> list[RankedFile]:
    """Rank files, riskiest first.

    signals maps path -> content-signal reasons found in it (from search_code).
    """
    weights = {reason: weight for reason, weight, _ in CONTENT_SIGNALS}
    by_file: dict[str, list[Finding]] = {}
    for f in static_findings:
        by_file.setdefault(f.file_path, []).append(f)

    ranked = []
    for path in paths:
        rf = RankedFile(path=path, language=language_of(path) or "unknown")
        lowered = path.lower()
        for keyword, weight in PATH_SIGNALS.items():
            if re.search(rf"(^|[/_.\-]){keyword}", lowered):
                rf.score += weight
                rf.reasons.append(f"path:{keyword}")
        for reason in sorted(signals.get(path, ())):
            rf.score += weights.get(reason, 1)
            rf.reasons.append(reason)
        static = by_file.get(path, [])
        if static:
            rf.score += sum(SEVERITY_WEIGHT[f.severity.value] for f in static)
            rf.reasons.append(f"static:{len(static)}")
        if re.search(r"(^|/)(tests?|__tests__)/|(^|/)test_[^/]*$|_test\.py$|\.spec\.", path):
            rf.score = max(0, rf.score - 4)
            rf.reasons.append("test-file")
        ranked.append(rf)
    ranked.sort(key=lambda r: (-r.score, r.path))
    return ranked


def group_files(selected: list[RankedFile], groups: int) -> list[list[RankedFile]]:
    """Split the files chosen for review into at most `groups` groups by directory,
    balancing the number of files (riskiest files are spread first)."""
    if not selected:
        return []
    by_dir: dict[str, list[RankedFile]] = defaultdict(list)
    for r in selected:
        by_dir[str(PurePosixPath(r.path).parent)].append(r)
    buckets: list[list[RankedFile]] = [[] for _ in range(min(groups, len(selected)))]
    for _, files in sorted(by_dir.items(), key=lambda kv: -len(kv[1])):
        for r in files:
            min(buckets, key=len).append(r)
    return [b for b in buckets if b]


_HUNK_FUNC = re.compile(r"^@@[^@]*@@\s*(?:async\s+)?def\s+([A-Za-z_]\w*)")
_DEF_LINE = re.compile(r"^[+-]\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")
_FILE_LINE = re.compile(r"^\+\+\+ b/(.+)$")


def changed_functions(diff: str) -> dict[str, set[str]]:
    """Python functions a unified diff touches, per file: functions defined or removed on
    changed lines, and the function named in each hunk header (the one being edited)."""
    out: dict[str, set[str]] = {}
    current: str | None = None
    for line in diff.splitlines():
        m = _FILE_LINE.match(line)
        if m:
            current = m.group(1) if m.group(1).endswith(".py") else None
            continue
        if current is None:
            continue
        m = _HUNK_FUNC.match(line) or (_DEF_LINE.match(line) if line[:1] in "+-" else None)
        if m and not m.group(1).startswith("__"):
            out.setdefault(current, set()).add(m.group(1))
    return out
