"""Merge static-analysis findings with LLM findings without double counting.

Static findings win (their evidence comes from deterministic tools); an LLM finding on
the same lines adds a CWE/OWASP id when the static one has none. Two LLM findings on
the same issue keep the more severe one.
"""

from __future__ import annotations

from common.models import Category, Finding

LINE_TOLERANCE = 2


def _same_kind(a: Finding, b: Finding) -> bool:
    if a.cwe and b.cwe and a.cwe == b.cwe:
        return True
    # bugs and errors overlap in practice (a leak is reported as either)
    runtime = {Category.BUG, Category.ERROR}
    return a.category is b.category or (a.category in runtime and b.category in runtime)


def _overlaps(a: Finding, b: Finding) -> bool:
    return (
        a.file_path == b.file_path
        and a.start_line <= b.end_line + LINE_TOLERANCE
        and b.start_line <= a.end_line + LINE_TOLERANCE
    )


def is_duplicate(a: Finding, b: Finding) -> bool:
    return _overlaps(a, b) and _same_kind(a, b)


def merge_findings(static: list[Finding], llm: list[Finding]) -> tuple[list[Finding], int]:
    """Return (merged findings, number of LLM findings dropped as duplicates)."""
    merged = list(static)
    dropped = 0
    ordered = sorted(llm, key=lambda f: (-f.severity.rank, f.file_path, f.start_line))
    for candidate in ordered:
        dup_index = next((i for i, f in enumerate(merged) if is_duplicate(f, candidate)), None)
        if dup_index is None:
            merged.append(candidate)
            continue
        dropped += 1
        existing = merged[dup_index]
        updates = {}
        if not existing.cwe and candidate.cwe:
            updates["cwe"] = candidate.cwe
        if not existing.owasp and candidate.owasp:
            updates["owasp"] = candidate.owasp
        if updates:
            merged[dup_index] = existing.model_copy(update=updates)
    merged.sort(key=lambda f: (-f.severity.rank, f.file_path, f.start_line, f.id))
    return merged, dropped
