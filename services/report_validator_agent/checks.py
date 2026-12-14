"""Mechanical report checks (no LLM).

Checklist (project guide, Phase 6B):
- every finding has file path, line range, evidence, severity, explanation and fix
- all paths exist, and line numbers are within the file length
- the evidence is really at the cited lines
- summary counts equal the counts in the detail
- no duplicate findings
- CWE and OWASP ids are well formed
- every finding has a CWE, OWASP or rule reference (warning)

The report is checked as raw JSON, so a malformed report produces defects instead of
an exception.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Literal

from pydantic import BaseModel, ValidationError

from common.logging import mask_secrets
from common.models import Category, Finding, Severity, normalise_snippet
from services.scanner_agent.agent import parse_numbered
from services.scanner_agent.toolbox import Toolbox

REQUIRED_FIELDS = [
    "file_path",
    "start_line",
    "end_line",
    "evidence",
    "severity",
    "explanation",
    "suggested_fix",
]
_CWE = re.compile(r"^CWE-\d{1,5}$")
_OWASP = re.compile(r"^A(0[1-9]|10):20\d{2}(\s.+)?$")


class Defect(BaseModel):
    check: str
    level: Literal["error", "warning"] = "error"
    finding_id: str | None = None
    message: str
    source: Literal["mechanical", "llm"] = "mechanical"


def _fid(raw: dict, index: int) -> str:
    return str(raw.get("id") or f"#{index + 1}")


def check_structure(report: dict) -> tuple[list[Defect], list[Finding]]:
    """Field, format and duplicate checks. Returns defects and the findings that parsed."""
    defects: list[Defect] = []
    parsed: list[Finding] = []
    raw_findings = report.get("findings")
    if not isinstance(raw_findings, list):
        return [Defect(check="report_shape", message="report has no 'findings' list")], []
    for key in ("repo", "summary"):
        if key not in report:
            defects.append(Defect(check="report_shape", message=f"report has no '{key}'"))

    seen_ids: Counter[str] = Counter()
    for i, raw in enumerate(raw_findings):
        fid = _fid(raw, i) if isinstance(raw, dict) else f"#{i + 1}"
        if not isinstance(raw, dict):
            defects.append(Defect(check="finding_shape", finding_id=fid, message="not an object"))
            continue
        seen_ids[fid] += 1
        missing = [k for k in REQUIRED_FIELDS if raw.get(k) in (None, "", [])]
        if missing:
            defects.append(
                Defect(
                    check="missing_fields",
                    finding_id=fid,
                    message=f"missing or empty: {', '.join(missing)}",
                )
            )
        cwe, owasp = raw.get("cwe"), raw.get("owasp")
        if cwe and not _CWE.match(str(cwe)):
            defects.append(
                Defect(check="bad_cwe", finding_id=fid, message=f"malformed CWE id {cwe!r}")
            )
        if owasp and not _OWASP.match(str(owasp)):
            defects.append(
                Defect(check="bad_owasp", finding_id=fid, message=f"malformed OWASP id {owasp!r}")
            )
        rule = str(raw.get("rule_id") or "")
        if not (cwe or owasp or (rule and not rule.startswith("llm-"))):
            defects.append(
                Defect(
                    check="missing_reference",
                    level="warning",
                    finding_id=fid,
                    message="no CWE, OWASP or rule reference",
                )
            )
        try:
            parsed.append(Finding.model_validate(raw))
        except ValidationError as exc:
            if not missing:
                errs = "; ".join(
                    f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()[:3]
                )
                defects.append(Defect(check="invalid_finding", finding_id=fid, message=errs))

    for fid, count in seen_ids.items():
        if count > 1:
            defects.append(
                Defect(check="duplicate_id", finding_id=fid, message=f"id used {count} times")
            )
    by_fp: dict[str, list[str]] = {}
    for f in parsed:
        by_fp.setdefault(f"{f.fingerprint()}:{f.start_line}", []).append(f.id)
    for ids in by_fp.values():
        if len(ids) > 1:
            defects.append(
                Defect(
                    check="duplicate_finding",
                    finding_id=ids[1],
                    message=f"same rule, file, lines and evidence as {ids[0]}",
                )
            )
    return defects, parsed


def check_summary(report: dict, findings: list[Finding]) -> list[Defect]:
    """The summary must agree with the detail (counted from findings that parsed)."""
    summary = report.get("summary")
    if not isinstance(summary, dict):
        return []
    defects = []
    raw_total = len(report.get("findings") or [])

    def compare(label: str, claimed, actual) -> None:
        if claimed != actual:
            defects.append(
                Defect(
                    check="summary_mismatch",
                    message=f"summary {label} is {claimed}, but the report lists {actual}",
                )
            )

    compare("total", summary.get("total"), raw_total)
    sev = Counter(f.severity.value for f in findings)
    for s in Severity:
        compare(
            f"by_severity.{s.value}",
            (summary.get("by_severity") or {}).get(s.value, 0),
            sev[s.value],
        )
    cat = Counter(f.category.value for f in findings)
    for c in Category:
        compare(
            f"by_category.{c.value}",
            (summary.get("by_category") or {}).get(c.value, 0),
            cat[c.value],
        )
    compare("blocking", summary.get("blocking"), sum(1 for f in findings if f.is_blocking_kind))
    changes = report.get("changes") or {}
    if changes:
        ids = {f.id for f in findings}
        unknown = sorted(set(changes) - ids)
        if unknown:
            defects.append(
                Defect(
                    check="change_tag_unknown_id", message=f"change tags for unknown ids {unknown}"
                )
            )
        compare("new", summary.get("new", 0), sum(1 for v in changes.values() if v == "new"))
        compare(
            "existing",
            summary.get("existing", 0),
            sum(1 for v in changes.values() if v == "existing"),
        )
    if "fixed" in report:
        compare("fixed", summary.get("fixed", 0), len(report.get("fixed") or []))
    if "suppressed" in report:
        compare("suppressed", summary.get("suppressed", 0), len(report.get("suppressed") or []))
    return defects


async def check_against_repo(toolbox: Toolbox, repo: str, findings: list[Finding]) -> list[Defect]:
    """Paths exist, lines are within the file, and the evidence is at those lines."""
    defects: list[Defect] = []
    sizes: dict[str, int | None] = {}
    for path in sorted({f.file_path for f in findings}):
        try:
            sizes[path] = int((await toolbox.file_info(repo, path))["lines"])
        except Exception:  # noqa: BLE001 - any failure means the path cannot be confirmed
            sizes[path] = None
    for f in findings:
        lines = sizes.get(f.file_path)
        if lines is None:
            defects.append(
                Defect(
                    check="path_not_found", finding_id=f.id, message=f"{f.file_path} does not exist"
                )
            )
            continue
        if f.end_line > lines:
            defects.append(
                Defect(
                    check="line_out_of_range",
                    finding_id=f.id,
                    message=(
                        f"lines {f.start_line}-{f.end_line} but {f.file_path} has {lines} lines"
                    ),
                )
            )
            continue
        text = await toolbox.read_file(repo, f.file_path, f.start_line, f.end_line)
        actual = "\n".join(code for _, code in parse_numbered(text))
        wanted = normalise_snippet(mask_secrets(f.evidence))
        if not wanted or wanted not in normalise_snippet(mask_secrets(actual)):
            defects.append(
                Defect(
                    check="evidence_mismatch",
                    finding_id=f.id,
                    message=f"evidence is not at {f.file_path}:{f.start_line}-{f.end_line}",
                )
            )
    return defects
