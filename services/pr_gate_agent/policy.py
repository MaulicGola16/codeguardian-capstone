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
) -> GateResult:
    """Apply the gate policy to the validated findings of one pull request.

    Order matters, and the first matching rule wins:
    1. scan failed, timed out or the report failed validation -> BLOCK (fail closed)
    2. any critical or major vulnerability, bug or error       -> BLOCK
    3. only minor findings or code smells                      -> APPROVE with warnings
    4. no findings                                             -> APPROVE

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
    if blocking:
        worst = blocking[0].severity
        return GateResult(
            Decision.BLOCK,
            [f"{len(blocking)} blocking finding(s); worst severity is {worst.value}."],
            blocking=blocking,
            warnings=[f for f in confirmed if not f.is_blocking_kind],
            counts=counts,
        )

    if confirmed:
        return GateResult(
            Decision.APPROVE_WITH_WARNINGS,
            [f"{len(confirmed)} non-blocking finding(s): minor issues or code smells."],
            warnings=confirmed,
            counts=counts,
        )

    return GateResult(Decision.APPROVE, ["No findings."], counts=counts)


__all__ = ["Decision", "GateResult", "decide"]
