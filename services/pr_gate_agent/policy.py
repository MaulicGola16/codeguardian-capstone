"""PR gate decision policy (project guide, section 4.4).

The LLM supplies findings; this code makes the decision. It is deterministic,
has no model calls, and fails closed: anything unexpected blocks the merge.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from common.models import Finding
from services.pr_gate_agent.scope import ChangeScope


class Decision(StrEnum):
    APPROVE = "approve"
    APPROVE_WITH_WARNINGS = "approve_with_warnings"
    BLOCK = "block"


@dataclass(frozen=True)
class GateResult:
    decision: Decision
    reasons: list[str]
    blocking: list[Finding] = field(default_factory=list)
    warnings: list[Finding] = field(default_factory=list)
    # blocking-kind findings in code the pull request did not change (listed, not blocking)
    pre_existing: list[Finding] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def check_conclusion(self) -> str:
        """GitHub check run conclusion."""
        return "failure" if self.decision is Decision.BLOCK else "success"

    @property
    def review_event(self) -> str:
        """GitHub pull request review event."""
        return "REQUEST_CHANGES" if self.decision is Decision.BLOCK else "APPROVE"


def decide(
    findings: Iterable[Finding],
    *,
    scan_ok: bool = True,
    report_ok: bool = True,
    error: str | None = None,
    scope: ChangeScope | None = None,
) -> GateResult:
    """Apply the gate policy to the validated findings of one pull request.

    Order matters, and the first matching rule wins:
    1. scan failed, timed out or the report failed validation -> BLOCK (fail closed)
    2. any critical or major vulnerability, bug or error       -> BLOCK
    3. only minor findings or code smells                      -> APPROVE with warnings
    4. no findings                                             -> APPROVE

    With a ``scope`` (the PR's changed files and lines), rule 2 only counts findings in or
    next to the changed lines; blocking-kind findings elsewhere (code the PR did not touch,
    neighbouring files scanned for context) are listed as pre-existing warnings. Without a
    scope every finding counts, as for a full scan.

    Findings the Code Validation Agent did not confirm (validated=False) are ignored.
    Reviewer overrides are handled outside this function and recorded separately.
    """
    if not scan_ok or not report_ok or error:
        reason = error or ("scan did not complete" if not scan_ok else "report failed validation")
        return GateResult(
            Decision.BLOCK, [f"Fail closed: {reason}. A human must re-run the check."]
        )

    confirmed = sorted(
        (f for f in findings if f.validated),
        key=lambda f: (-f.severity.rank, f.file_path, f.start_line),
    )
    counts = dict(Counter(f.severity.value for f in confirmed))

    blocking = [f for f in confirmed if f.is_blocking_kind]
    pre_existing: list[Finding] = []
    if scope is not None:
        pre_existing = [
            f for f in blocking if not scope.touches(f.file_path, f.start_line, f.end_line)
        ]
        blocking = [f for f in blocking if f not in pre_existing]
    if blocking:
        worst = blocking[0].severity
        reasons = [f"{len(blocking)} blocking finding(s); worst severity is {worst.value}."]
        if pre_existing:
            reasons.append(f"{len(pre_existing)} more in code this pull request did not change.")
        return GateResult(
            Decision.BLOCK,
            reasons,
            blocking=blocking,
            warnings=[f for f in confirmed if f not in blocking],
            pre_existing=pre_existing,
            counts=counts,
        )

    if confirmed:
        reasons = []
        minor = len(confirmed) - len(pre_existing)
        if minor:
            reasons.append(f"{minor} non-blocking finding(s): minor issues or code smells.")
        if pre_existing:
            reasons.append(
                f"{len(pre_existing)} serious finding(s) in code this pull request did not "
                "change (pre-existing): listed, not blocking."
            )
        return GateResult(
            Decision.APPROVE_WITH_WARNINGS,
            reasons,
            warnings=confirmed,
            pre_existing=pre_existing,
            counts=counts,
        )

    return GateResult(Decision.APPROVE, ["No findings."], counts=counts)


__all__ = ["Decision", "GateResult", "decide"]
