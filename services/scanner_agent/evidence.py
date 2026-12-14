"""Turn LLM candidates into Findings, keeping only those whose evidence is real.

The LLM is never trusted for file paths or line numbers: the file path is the one the
code asked it to review, and the evidence must be found in that file. If the quoted
code is found at other lines, the lines are corrected; if it is not found, the
candidate is rejected as a hallucination.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from pydantic import ValidationError

from common.logging import mask_secrets
from common.models import Category, Finding, Severity
from services.scanner_agent.prompts import CandidateFinding

_LINE_NUMBER_PREFIX = re.compile(r"^\s*\d+:\s?")
_OWASP = re.compile(r"A(0[1-9]|10):20\d\d")
_CWE = re.compile(r"CWE-?\s?(\d{1,5})", re.IGNORECASE)
MIN_LINE_CHARS = 3
# LLM findings share one rule id so their fingerprint depends on file and code only.
LLM_RULE_ID = "llm-review"
# CWEs that describe runtime defects: a "code smell" tagged with one is really a bug.
RUNTIME_DEFECT_CWES = {"CWE-193", "CWE-404", "CWE-476", "CWE-772", "CWE-775", "CWE-1188"}


@dataclass(frozen=True)
class Rejection:
    file_path: str
    title: str
    reason: str
    evidence: str = ""
    start_line: int = 0

    def as_dict(self) -> dict:
        return {
            "file_path": self.file_path,
            "title": self.title,
            "reason": self.reason,
            "start_line": self.start_line,
            "evidence": self.evidence[:300],
        }


def _norm(line: str) -> str:
    """Drop all whitespace: models often add or remove spaces when quoting code."""
    return "".join(line.split())


def evidence_lines(evidence: str) -> list[str]:
    """Evidence split into normalised, non-empty lines, with any 'N: ' prefixes removed."""
    lines = []
    for raw in evidence.replace("\r\n", "\n").split("\n"):
        line = _norm(
            _LINE_NUMBER_PREFIX.sub("", raw, count=1) if _LINE_NUMBER_PREFIX.match(raw) else raw
        )
        if line and line not in {"...", "…"}:
            lines.append(line)
    return lines


def locate(file_lines: list[str], evidence: str, near: int) -> tuple[int, int] | None:
    """Find the evidence in the file; return (start, end) lines nearest to `near`.

    Each evidence line must appear (whitespace-normalised) inside consecutive non-blank
    file lines; a short fragment of a line is accepted, an empty one is not.
    """
    wanted = evidence_lines(evidence)
    if not wanted or any(len(w) < MIN_LINE_CHARS for w in wanted):
        return None
    normalised = [_norm(line) for line in file_lines]
    # indices of non-blank lines, so blank lines inside the quoted block do not break a match
    code_idx = [i for i, line in enumerate(normalised) if line]
    matches = []
    for pos in range(len(code_idx) - len(wanted) + 1):
        window = [code_idx[pos + j] for j in range(len(wanted))]
        if all(w in normalised[i] for w, i in zip(wanted, window, strict=True)):
            matches.append((window[0] + 1, window[-1] + 1))
    if not matches:
        return None
    return min(matches, key=lambda m: (abs(m[0] - near), m[0]))


def _clean_cwe(value: str | None) -> str | None:
    if not value:
        return None
    m = _CWE.search(value)
    return f"CWE-{m.group(1)}" if m else None


def _clean_owasp(value: str | None) -> str | None:
    if not value:
        return None
    m = _OWASP.search(value)
    return m.group(0) if m else None


def to_finding(
    candidate: CandidateFinding,
    file_path: str,
    file_lines: list[str],
) -> Finding | Rejection:
    span = locate(file_lines, candidate.evidence, candidate.start_line)
    if span is None:
        return Rejection(
            file_path,
            candidate.title,
            "evidence not found in file",
            candidate.evidence,
            candidate.start_line,
        )
    start, end = span
    explanation = candidate.explanation.strip()
    refs = [r.strip() for r in candidate.references if r.strip()]
    if refs:
        explanation += "\n\nReferences: " + "; ".join(dict.fromkeys(refs))
    category = Category(candidate.category)
    severity = Severity(candidate.severity)
    cwe = _clean_cwe(candidate.cwe)
    if category is Category.CODE_SMELL and cwe in RUNTIME_DEFECT_CWES:
        category = Category.BUG
        severity = max(severity, Severity.MINOR, key=lambda s: s.rank)
    if category is Category.CODE_SMELL and severity.rank > Severity.MINOR.rank:
        severity = Severity.MINOR  # smells never block (section 4.3)
    try:
        finding = Finding(
            id="pending",
            category=category,
            severity=severity,
            title=candidate.title.strip()[:200] or "Untitled issue",
            file_path=file_path,
            start_line=start,
            end_line=end,
            evidence=mask_secrets("\n".join(file_lines[start - 1 : end])),
            explanation=explanation or candidate.title,
            rule_id=LLM_RULE_ID,  # stable fingerprint: titles vary between runs
            cwe=cwe,
            owasp=_clean_owasp(candidate.owasp),
            suggested_fix=candidate.suggested_fix.strip() or "See explanation.",
            source="llm",
        )
    except ValidationError as exc:
        return Rejection(file_path, candidate.title, f"invalid finding: {exc.errors()[0]['msg']}")
    return finding.model_copy(update={"id": f"LLM-{finding.fingerprint()[:12]}"})
