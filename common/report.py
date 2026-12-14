"""The JSON report draft that the Report Generator produces and the Report Validation
Agent checks. HTML and PDF renderings (later phases) are built from this structure.
"""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import UTC, datetime

from pydantic import BaseModel, Field

from common.models import Category, Finding, Severity


class ReportSummary(BaseModel):
    total: int
    by_severity: dict[str, int]
    by_category: dict[str, int]
    blocking: int
    new: int = 0  # change since the last scan (Phase 7)
    existing: int = 0
    fixed: int = 0
    suppressed: int = 0


class Report(BaseModel):
    report_id: str
    repo: str
    generated_at: str
    scan_complete: bool
    summary: ReportSummary
    findings: list[Finding]
    changes: dict[str, str] = Field(
        default_factory=dict, description="finding id -> 'new' or 'existing'"
    )
    fixed: list[Finding] = Field(
        default_factory=list, description="open in the last scan, not found in this one"
    )
    suppressed: list[Finding] = Field(
        default_factory=list, description="appendix: hidden by developer feedback"
    )


def summarise(findings: list[Finding]) -> ReportSummary:
    sev = Counter(f.severity.value for f in findings)
    cat = Counter(f.category.value for f in findings)
    return ReportSummary(
        total=len(findings),
        by_severity={s.value: sev.get(s.value, 0) for s in Severity},
        by_category={c.value: cat.get(c.value, 0) for c in Category},
        blocking=sum(1 for f in findings if f.is_blocking_kind),
    )


def build_report(
    repo: str,
    findings: list[Finding],
    *,
    suppressed: list[Finding] | None = None,
    scan_complete: bool = True,
    changes: dict[str, str] | None = None,
    fixed: list[Finding] | None = None,
) -> Report:
    ordered = sorted(findings, key=lambda f: (-f.severity.rank, f.file_path, f.start_line))
    changes = {f.id: str(changes[f.id]) for f in ordered if changes and f.id in changes}
    summary = summarise(ordered)
    summary.new = sum(1 for v in changes.values() if v == "new")
    summary.existing = sum(1 for v in changes.values() if v == "existing")
    summary.fixed = len(fixed or [])
    summary.suppressed = len(suppressed or [])
    return Report(
        report_id=f"rpt-{uuid.uuid4().hex[:12]}",
        repo=repo,
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
        scan_complete=scan_complete,
        summary=summary,
        findings=ordered,
        changes=changes,
        fixed=list(fixed or []),
        suppressed=list(suppressed or []),
    )
