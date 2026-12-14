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


class Report(BaseModel):
    report_id: str
    repo: str
    generated_at: str
    scan_complete: bool
    summary: ReportSummary
    findings: list[Finding]
    suppressed: list[Finding] = Field(default_factory=list)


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
) -> Report:
    ordered = sorted(findings, key=lambda f: (-f.severity.rank, f.file_path, f.start_line))
    return Report(
        report_id=f"rpt-{uuid.uuid4().hex[:12]}",
        repo=repo,
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
        scan_complete=scan_complete,
        summary=summarise(ordered),
        findings=ordered,
        suppressed=list(suppressed or []),
    )
