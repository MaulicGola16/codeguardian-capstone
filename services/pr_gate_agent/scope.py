"""Which lines a pull request changed, for diff-aware gating (Phase 13).

The gate blocks only on findings in or next to the lines a pull request adds or edits;
findings in code the PR did not touch are reported as pre-existing warnings. Line
numbers are those of the new version of each file (the version that was scanned).

Fail closed: a changed file without line information in the diff (binary, truncated or
unparsable diff) counts as changed everywhere, and no diff at all means no scoping.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_NEW_FILE = re.compile(r"^\+\+\+ (?:b/)?(.+?)\s*$")
_HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

# A finding this many lines from a change still counts as caused by it (a query built on
# a changed line but reported where it runs, a removed sanitiser just above a sink).
CONTEXT_LINES = 3


def changed_lines(diff: str) -> dict[str, set[int]]:
    """New-file line numbers added or edited per file. A deletion marks the new-file
    lines on either side of it, so removing a check still touches the code around it.

    Hunk bodies are consumed by the line counts in their ``@@`` headers, so an added code
    line that happens to look like a file header ("+++ b/other.py") is read as code."""
    out: dict[str, set[int]] = {}
    path: str | None = None
    line = old_left = new_left = 0
    for raw in diff.splitlines():
        if old_left > 0 or new_left > 0:  # inside a hunk
            if raw.startswith("\\"):  # "\ No newline at end of file"
                continue
            tag = raw[:1]
            if tag == "+":
                if path is not None:
                    out[path].add(line)
                line += 1
                new_left -= 1
            elif tag == "-":
                if path is not None:
                    out[path].update({max(line - 1, 1), line})
                old_left -= 1
            else:  # context (a blank context line may have lost its leading space)
                line += 1
                old_left -= 1
                new_left -= 1
            continue
        m = _HUNK.match(raw)
        if m:
            old_left = int(m.group(1)) if m.group(1) is not None else 1
            line = int(m.group(2))
            new_left = int(m.group(3)) if m.group(3) is not None else 1
            continue
        if raw.startswith("+++ "):
            m = _NEW_FILE.match(raw)
            path = None if not m or m.group(1) == "/dev/null" else m.group(1)
            if path is not None:
                out.setdefault(path, set())
        elif raw.startswith("diff --git"):
            path = None
    return out


@dataclass(frozen=True)
class ChangeScope:
    """The part of the repository a pull request changed."""

    files: frozenset[str]  # files the PR changed (from the PR's file list)
    lines: dict[str, set[int]] = field(default_factory=dict)  # from the diff

    @classmethod
    def from_pr(cls, files: list[str] | None, diff: str | None) -> ChangeScope | None:
        """None (no scoping, every finding counts) without both a file list and a diff."""
        if not files or not diff:
            return None
        return cls(frozenset(files), changed_lines(diff))

    def touches(self, path: str, start: int, end: int) -> bool:
        if path not in self.files:
            return False  # neighbouring file scanned for context, not changed
        lines = self.lines.get(path)
        if not lines:
            return True  # changed, but no line information: fail closed
        lo, hi = start - CONTEXT_LINES, max(end, start) + CONTEXT_LINES
        return any(lo <= n <= hi for n in lines)


__all__ = ["CONTEXT_LINES", "ChangeScope", "changed_lines"]
