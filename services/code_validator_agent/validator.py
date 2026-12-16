"""Code Validation Agent.

For each candidate finding, in order:

1. Evidence: read 30-60 lines around the reported location through repo-mcp and reject
   the finding if its evidence is not at the reported lines (or the lines do not exist).
2. Memory: suppress it if a developer marked the same fingerprint, or the same rule in a
   matching path, as a false positive or accepted risk.
3. Judgement: the LLM decides, per file, whether each remaining finding is real,
   reachable and unmitigated, and proposes category, severity and confidence.
4. Decision (plain code): reject false positives and low-confidence findings; a severity
   moves at most one level unless the LLM found a mitigation; a vulnerability keeps its
   category; code smells stay at most minor.

A file whose judgement fails keeps its findings unvalidated and marks the run
incomplete, so the PR gate fails closed.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass

from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage
from pydantic import BaseModel, Field, ValidationError

from common.denylist import is_denied
from common.logging import get_logger, mask_secrets
from common.models import Category, Finding, Severity, normalise_snippet
from services.code_validator_agent.memory import FeedbackStore, find_suppression
from services.code_validator_agent.prompts import (
    FILE_PROMPT,
    SUBMIT_TOOL,
    SYSTEM_PROMPT,
    SubmitVerdicts,
    Verdict,
)
from services.scanner_agent.agent import parse_numbered
from services.scanner_agent.prompts import escape_untrusted
from services.scanner_agent.toolbox import BudgetExceeded, Toolbox

log = get_logger(__name__)

CONTEXT_BEFORE = 20
CONTEXT_AFTER = 20
MAX_CONTEXT = 60
DEFAULT_MIN_CONFIDENCE = 0.5
SEVERITY_ORDER = [Severity.INFO, Severity.MINOR, Severity.MAJOR, Severity.CRITICAL]


class Decision(BaseModel):
    finding_id: str
    file_path: str
    title: str
    outcome: str  # validated | rejected | suppressed | unverified
    stage: str  # evidence | memory | llm | confidence | error
    reason: str = ""
    severity_before: str
    severity_after: str | None = None
    category_before: str
    category_after: str | None = None
    confidence: float | None = None


class ValidationResult(BaseModel):
    repo: str
    complete: bool
    validated: list[Finding]
    unverified: list[Finding] = Field(default_factory=list)
    suppressed: list[Finding] = Field(default_factory=list)
    decisions: list[Decision] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    llm_calls: int = 0
    tool_calls: int = 0
    seconds: float = 0.0

    @property
    def rejected(self) -> list[Decision]:
        return [d for d in self.decisions if d.outcome == "rejected"]


@dataclass
class _Window:
    start: int
    end: int


def context_windows(findings: list[Finding]) -> list[_Window]:
    """30-60 lines around each finding, merged where they overlap."""
    windows = []
    for f in sorted(findings, key=lambda f: f.start_line):
        start = max(1, f.start_line - CONTEXT_BEFORE)
        end = max(f.end_line + CONTEXT_AFTER, start + 29)  # at least 30 lines
        end = max(min(end, start + MAX_CONTEXT - 1), f.end_line)  # at most 60, unless longer
        if windows and start <= windows[-1].end + 1:
            windows[-1].end = max(windows[-1].end, end)
        else:
            windows.append(_Window(start, end))
    return windows


def _norm(text: str) -> str:
    return normalise_snippet(mask_secrets(text))


def evidence_matches(finding: Finding, lines: dict[int, str]) -> str | None:
    """None if the evidence is at the reported lines, otherwise the reason it is not.

    Both sides are secret-masked first, because static findings store masked evidence.
    """
    if any(n not in lines for n in range(finding.start_line, finding.end_line + 1)):
        return f"lines {finding.start_line}-{finding.end_line} do not exist in the file"
    actual = "\n".join(lines[n] for n in range(finding.start_line, finding.end_line + 1))
    wanted = _norm(finding.evidence)
    if not wanted or wanted not in _norm(actual):
        return "evidence does not match the code at the reported lines"
    return None


def move_severity(before: Severity, proposed: Severity, *, mitigated: bool) -> Severity:
    if mitigated:
        return proposed
    i, j = SEVERITY_ORDER.index(before), SEVERITY_ORDER.index(proposed)
    step = max(-1, min(1, j - i))
    return SEVERITY_ORDER[i + step]


def apply_verdict(
    finding: Finding, verdict: Verdict, min_confidence: float
) -> tuple[Finding | None, Decision]:
    decision = Decision(
        finding_id=finding.id,
        file_path=finding.file_path,
        title=finding.title,
        outcome="rejected",
        stage="llm",
        reason=mask_secrets(verdict.justification),
        severity_before=finding.severity.value,
        category_before=finding.category.value,
        confidence=verdict.confidence,
    )
    if verdict.verdict == "false_positive":
        return None, decision
    if verdict.confidence < min_confidence:
        decision.stage = "confidence"
        decision.reason = f"confidence {verdict.confidence:.2f} < {min_confidence}: " + (
            decision.reason
        )
        return None, decision

    category = Category(verdict.category)
    if finding.category is Category.VULNERABILITY:
        category = Category.VULNERABILITY  # only rejection can remove a security finding
    severity = move_severity(
        finding.severity, Severity(verdict.severity), mitigated=verdict.mitigated
    )
    if category is Category.CODE_SMELL and severity.rank > Severity.MINOR.rank:
        severity = Severity.MINOR
    note = f"Validation ({verdict.verdict}, confidence {verdict.confidence:.2f}"
    note += ", reachable" if verdict.reachable else ", not shown to be reachable"
    note += ", mitigation present" if verdict.mitigated else ""
    note += f"): {mask_secrets(verdict.justification)}"
    validated = finding.model_copy(
        update={
            "category": category,
            "severity": severity,
            "confidence": round(verdict.confidence, 2),
            "validated": True,
            "evidence": mask_secrets(finding.evidence),
            "explanation": mask_secrets(finding.explanation) + "\n\n" + note,
            "suggested_fix": mask_secrets(
                (verdict.improved_fix or "").strip() or finding.suggested_fix
            ),
        }
    )
    decision.outcome = "validated"
    decision.severity_after = severity.value
    decision.category_after = category.value
    return validated, decision


def evidence_only(finding: Finding) -> tuple[Finding, Decision]:
    """A finding in a file on the LLM deny-list: confirmed by its evidence alone."""
    note = (
        "Validation (evidence confirmed; not sent to the model: the file is on the deny-list "
        "for secrets, keys and customer data)."
    )
    validated = finding.model_copy(
        update={
            "validated": True,
            "confidence": max(finding.confidence, 0.8),
            "evidence": mask_secrets(finding.evidence),
            "explanation": mask_secrets(finding.explanation) + "\n\n" + note,
            "suggested_fix": mask_secrets(finding.suggested_fix),
        }
    )
    decision = Decision(
        finding_id=finding.id,
        file_path=finding.file_path,
        title=finding.title,
        outcome="validated",
        stage="evidence",
        reason="evidence matched; file on the LLM deny-list, not judged by the model",
        severity_before=finding.severity.value,
        category_before=finding.category.value,
        severity_after=finding.severity.value,
        category_after=finding.category.value,
        confidence=validated.confidence,
    )
    return validated, decision


def with_sources(finding: Finding, citations: list[str]) -> Finding:
    """Cite the knowledge-base passages the judge was given for this finding's CWE, so the
    explanation is grounded (report specification: source citation)."""
    known = finding.explanation
    new = [c for c in dict.fromkeys(citations) if c not in known]
    if not new:
        return finding
    return finding.model_copy(
        update={"explanation": known + "\n\nKnowledge sources: " + "; ".join(new)}
    )


_PLACEHOLDER_FIX = re.compile(r"^\s*(see\b|https?://|refer to\b)", re.IGNORECASE)


def fix_is_placeholder(text: str) -> bool:
    """True when a suggested fix is only a pointer to documentation, not a fix."""
    words = text.split()
    return len(words) < 4 or bool(_PLACEHOLDER_FIX.match(text))


def _candidate_text(f: Finding) -> str:
    fix = escape_untrusted(mask_secrets(f.suggested_fix))[:400]
    if fix_is_placeholder(f.suggested_fix):
        fix += "  <- only a pointer: write a concrete improved_fix for this code"
    return (
        f"- id: {f.id}\n  source: {f.source or 'unknown'}  rule: {f.rule_id or '-'}  "
        f"cwe: {f.cwe or '-'}\n  category: {f.category.value}  severity: {f.severity.value}\n"
        f"  lines: {f.start_line}-{f.end_line}\n  title: {f.title}\n"
        f"  evidence: {escape_untrusted(mask_secrets(f.evidence))!r}\n"
        f"  explanation: {escape_untrusted(mask_secrets(f.explanation))[:600]}\n"
        f"  suggested_fix: {fix}"
    )


class CodeValidator:
    def __init__(
        self,
        toolbox: Toolbox,
        model,
        feedback: FeedbackStore,
        *,
        min_confidence: float = DEFAULT_MIN_CONFIDENCE,
        concurrency: int = 4,
        deny: tuple[str, ...] | None = None,
    ):
        from common.denylist import configured

        self._deny = configured() if deny is None else deny
        self._toolbox = toolbox
        self._feedback = feedback
        self._min_confidence = min_confidence
        self._concurrency = concurrency
        self._judge = model.bind_tools([SubmitVerdicts], tool_choice=SUBMIT_TOOL)

    async def validate(
        self, repo: str, findings: list[Finding], *, memory_repo: str | None = None
    ) -> ValidationResult:
        """repo is the workspace to read code from; memory_repo (default: repo) is the
        repository whose developer feedback applies, e.g. 'owner/name' for PR scans."""
        started = time.monotonic()
        result = ValidationResult(repo=repo, complete=True, validated=[])
        try:
            feedback = self._feedback.entries(memory_repo or repo)
        except Exception as exc:  # noqa: BLE001 - memory outage must not drop findings
            feedback = []
            result.complete = False
            result.errors.append(f"feedback memory unavailable: {str(exc)[:200]}")

        by_file: dict[str, list[Finding]] = {}
        for f in findings:
            by_file.setdefault(f.file_path, []).append(f)
        semaphore = asyncio.Semaphore(self._concurrency)

        async def one_file(path: str, file_findings: list[Finding]) -> None:
            async with semaphore:
                try:
                    await self._validate_file(repo, path, file_findings, feedback, result)
                except Exception as exc:  # noqa: BLE001 - fail closed per file
                    reason = f"{type(exc).__name__}: {str(exc)[:300]}"
                    if isinstance(exc, BudgetExceeded):
                        reason = f"budget: {exc}"
                    result.complete = False
                    result.errors.append(f"{path}: {reason}")
                    done = {d.finding_id for d in result.decisions}
                    for f in file_findings:
                        if f.id not in done:
                            result.unverified.append(f)
                            result.decisions.append(self._unverified(f, reason))

        await asyncio.gather(*(one_file(p, fs) for p, fs in sorted(by_file.items())))
        result.validated.sort(key=lambda f: (-f.severity.rank, f.file_path, f.start_line))
        result.decisions.sort(key=lambda d: (d.file_path, d.finding_id))
        result.llm_calls = self._toolbox.budget.llm_calls
        result.tool_calls = self._toolbox.budget.tool_calls
        result.seconds = round(time.monotonic() - started, 1)
        log.info(
            "validation finished",
            extra={
                "repo": repo,
                "validated": len(result.validated),
                "rejected": len(result.rejected),
                "suppressed": len(result.suppressed),
                "complete": result.complete,
            },
        )
        return result

    @staticmethod
    def _unverified(f: Finding, reason: str) -> Decision:
        return Decision(
            finding_id=f.id,
            file_path=f.file_path,
            title=f.title,
            outcome="unverified",
            stage="error",
            reason=reason,
            severity_before=f.severity.value,
            category_before=f.category.value,
        )

    async def _read_windows(self, repo: str, path: str, findings: list[Finding]) -> dict[int, str]:
        lines: dict[int, str] = {}
        for w in context_windows(findings):
            text = await self._toolbox.read_file(repo, path, w.start, w.end)
            lines.update(parse_numbered(text))
        return lines

    async def _validate_file(
        self,
        repo: str,
        path: str,
        findings: list[Finding],
        feedback: list,
        result: ValidationResult,
    ) -> None:
        lines = await self._read_windows(repo, path, findings)

        to_judge: list[Finding] = []
        for f in findings:
            problem = evidence_matches(f, lines)
            if problem:
                result.decisions.append(
                    Decision(
                        finding_id=f.id,
                        file_path=f.file_path,
                        title=f.title,
                        outcome="rejected",
                        stage="evidence",
                        reason=problem,
                        severity_before=f.severity.value,
                        category_before=f.category.value,
                    )
                )
                continue
            entry = find_suppression(feedback, f)
            if entry:
                result.suppressed.append(f)
                result.decisions.append(
                    Decision(
                        finding_id=f.id,
                        file_path=f.file_path,
                        title=f.title,
                        outcome="suppressed",
                        stage="memory",
                        reason=f"{entry.decision.value} by {entry.user}: {entry.reason}",
                        severity_before=f.severity.value,
                        category_before=f.category.value,
                    )
                )
                continue
            if is_denied(path, self._deny):
                # never sent to the model: the evidence check above is the validation
                validated, decision = evidence_only(f)
                result.validated.append(validated)
                result.decisions.append(decision)
                continue
            to_judge.append(f)
        if not to_judge:
            return

        verdicts, sources = await self._judge_file(path, to_judge, lines)
        for f in to_judge:
            verdict = verdicts.get(f.id)
            if verdict is None:
                result.complete = False
                result.unverified.append(f)
                result.decisions.append(self._unverified(f, "no verdict returned"))
                continue
            validated, decision = apply_verdict(f, verdict, self._min_confidence)
            result.decisions.append(decision)
            if validated:
                result.validated.append(with_sources(validated, sources.get(f.cwe or "", [])))

    async def _guidance(self, findings: list[Finding]) -> tuple[str, dict[str, list[str]]]:
        """Knowledge-base passages for the findings' CWEs: the text the judge reads, and per
        CWE the citations of the passages that are about that CWE (put on the findings)."""
        cwes = sorted({f.cwe for f in findings if f.cwe})
        blocks = []
        sources: dict[str, list[str]] = {}
        for cwe in cwes[:4]:
            title = next(f.title for f in findings if f.cwe == cwe)
            try:
                passages = await self._toolbox.knowledge_search(f"{cwe} {title}", None, 2)
            except BudgetExceeded:
                raise
            except Exception as exc:  # noqa: BLE001 - judge without guidance, don't fail
                from common.errors import classify
                from common.telemetry import record_error

                code = classify(exc)
                record_error(code)
                log.warning(
                    "knowledge base unavailable; judging without guidance",
                    extra={"cwe": cwe, "error_code": str(code), "error": str(exc)[:200]},
                )
                break
            for p in passages[:2]:
                blocks.append(f"[{p.citation}]\n{p.content[:900]}")
                if cwe in (getattr(p, "cwe_ids", ()) or ()):
                    sources.setdefault(cwe, []).append(p.citation)
        return "\n\n".join(blocks) or "(none)", sources

    async def _judge_file(
        self, path: str, findings: list[Finding], lines: dict[int, str]
    ) -> tuple[dict[str, Verdict], dict[str, list[str]]]:
        code = "\n".join(f"{n}: {mask_secrets(lines[n])}" for n in sorted(lines))
        guidance, sources = await self._guidance(findings)
        prompt = FILE_PROMPT.format(
            path=path,
            code=escape_untrusted(code),
            candidates="\n".join(_candidate_text(f) for f in findings),
            guidance=guidance,
        )
        messages = [SystemMessage(SYSTEM_PROMPT), HumanMessage(prompt)]
        wanted = {f.id for f in findings}
        for attempt in range(2):
            self._toolbox.budget.spend_llm_call()
            ai = await self._judge.ainvoke(messages)
            self._toolbox.budget.record_usage(ai)
            calls = [c for c in (getattr(ai, "tool_calls", None) or []) if c["name"] == SUBMIT_TOOL]
            if not calls:
                raise RuntimeError("model did not return verdicts")
            try:
                submitted = SubmitVerdicts.model_validate(calls[0]["args"])
            except ValidationError as exc:
                if attempt == 1:
                    raise RuntimeError(f"invalid verdicts: {exc.errors()[0]['msg']}") from exc
                messages += [
                    ai,
                    ToolMessage(
                        content=f"Invalid arguments: {exc.errors()[:3]}. Resubmit all verdicts.",
                        tool_call_id=calls[0]["id"],
                    ),
                ]
                continue
            verdicts = {v.finding_id: v for v in submitted.verdicts if v.finding_id in wanted}
            missing = wanted - set(verdicts)
            if missing and attempt == 0:
                messages += [
                    ai,
                    ToolMessage(
                        content=f"Missing verdicts for {sorted(missing)}. Resubmit all verdicts.",
                        tool_call_id=calls[0]["id"],
                    ),
                ]
                continue
            return verdicts, sources
        return {}, sources
