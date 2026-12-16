"""Repo Scanner Agent: the planning loop.

1. Inventory the repository (repo-mcp list_files) and keep source files.
2. Run every static analyser once (analysis-mcp run_all_analysers).
3. Rank files by risk: path keywords, repo-wide content signals (search_code) and static
   findings.
4. Send the top files to the LLM (read through repo-mcp, with repository and knowledge
   tools available), within limits on files, tokens per file, tool calls and time.
5. Keep only LLM findings whose evidence exists, merge them with static findings and
   return candidate findings for the Code Validation Agent.

A run is ``complete`` only if static analysis succeeded and every selected file was
reviewed; an incomplete run must be treated as a scan failure by the PR gate.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field

from pydantic import BaseModel, Field

from common.config import Settings, get_settings
from common.injection import find_injection, summarize
from common.logging import get_logger
from common.models import Finding
from rag.documents import count_tokens
from services.scanner_agent.analyst import FileAnalysis, LLMAnalyst
from services.scanner_agent.merge import merge_findings
from services.scanner_agent.planner import CONTENT_SIGNALS, RankedFile, rank_files, source_files
from services.scanner_agent.toolbox import BudgetExceeded, Toolbox

log = get_logger(__name__)

PAGE_LINES = 500  # repo-mcp read_file returns at most 500 lines per call


class ScanLimits(BaseModel):
    max_files: int
    max_llm_files: int
    max_tokens_per_file: int
    max_tool_calls: int
    max_tool_rounds_per_file: int
    scan_timeout_seconds: int
    llm_concurrency: int

    @classmethod
    def from_settings(cls, s: Settings) -> ScanLimits:
        return cls(
            max_files=s.max_files,
            max_llm_files=s.max_llm_files,
            max_tokens_per_file=s.max_tokens_per_file,
            max_tool_calls=s.max_tool_calls,
            max_tool_rounds_per_file=s.max_tool_rounds_per_file,
            scan_timeout_seconds=s.scan_timeout_seconds,
            llm_concurrency=s.llm_concurrency,
        )


class ScanResult(BaseModel):
    repo: str
    complete: bool
    findings: list[Finding]
    static_findings: int = 0
    llm_findings: int = 0
    duplicates_dropped: int = 0
    files_total: int = 0
    source_files: int = 0
    ranked: list[dict] = Field(default_factory=list)
    analysed: list[dict] = Field(default_factory=list)
    skipped: list[dict] = Field(default_factory=list)
    rejected: list[dict] = Field(default_factory=list)
    static_tools: list[dict] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    # files whose text looks like instructions to the model: kinds and line numbers only
    security_events: list[dict] = Field(default_factory=list)
    tool_calls: int = 0
    llm_calls: int = 0
    seconds: float = 0.0
    limits: ScanLimits


@dataclass
class ScanPlan:
    """Inventory, static findings and the files chosen for LLM review."""

    result: ScanResult
    static: list[Finding] = field(default_factory=list)
    selected: list[RankedFile] = field(default_factory=list)


def parse_numbered(text: str) -> list[tuple[int, str]]:
    """Parse repo-mcp read_file output ('N: code' per line)."""
    out = []
    for raw in text.split("\n"):
        number, sep, code = raw.partition(": ")
        if not sep:
            number, sep, code = raw.partition(":")
        if sep and number.strip().isdigit():
            out.append((int(number), code))
    return out


class ScannerAgent:
    def __init__(self, toolbox: Toolbox, model, settings: Settings | None = None):
        self._toolbox = toolbox
        self._model = model
        self._settings = settings or get_settings()
        self._limits = ScanLimits.from_settings(self._settings)

    @property
    def limits(self) -> ScanLimits:
        return self._limits

    async def scan(self, repo: str, *, only_files: list[str] | None = None) -> ScanResult:
        """Plan, review and merge in one call (the LangGraph orchestrator runs the steps
        separately so it can review file groups in parallel)."""
        started = time.monotonic()
        plan = await self.plan(repo, only_files=only_files)
        analyses = await self.review(repo, plan.selected, plan.static, plan.result)
        return self.finish(plan, analyses, started)

    async def plan(self, repo: str, *, only_files: list[str] | None = None) -> ScanPlan:
        """Steps 1-3: inventory, static analysis and risk ranking."""
        lim = self._limits
        tb = self._toolbox
        result = ScanResult(repo=repo, complete=True, findings=[], limits=lim)
        plan = ScanPlan(result=result)
        try:
            all_files = await tb.list_files(repo, "**/*")
            result.files_total = len(all_files)
            sources = source_files(all_files)
            if only_files is not None:
                wanted = set(only_files)
                sources = [p for p in sources if p in wanted]
            result.source_files = len(sources)
            if len(sources) > lim.max_files:
                result.skipped += [
                    {"path": p, "reason": "max_files"} for p in sources[lim.max_files :]
                ]
                sources = sources[: lim.max_files]
            plan.static = await self._static_analysis(repo, result, set(sources), only_files)
            signals = await self._content_signals(repo, set(sources))
            ranked = rank_files(sources, signals, plan.static)
            result.ranked = [r.as_dict() for r in ranked]
            plan.selected = ranked[: lim.max_llm_files]
            result.skipped += [
                {"path": r.path, "reason": "max_llm_files"} for r in ranked[lim.max_llm_files :]
            ]
        except BudgetExceeded as exc:
            result.complete = False
            result.errors.append(f"budget: {exc}")
        except Exception as exc:  # noqa: BLE001 - report, never crash the pipeline
            result.complete = False
            result.errors.append(f"scan failed: {type(exc).__name__}: {str(exc)[:300]}")
        return plan

    async def review(
        self,
        repo: str,
        targets: list[RankedFile],
        static: list[Finding],
        result: ScanResult,
    ) -> list[FileAnalysis]:
        """Step 4: LLM review of the given files (errors are recorded in result)."""
        if not targets:
            return []
        try:
            return await self._analyse_files(repo, targets, static, result)
        except BudgetExceeded as exc:
            result.complete = False
            result.errors.append(f"budget: {exc}")
        except Exception as exc:  # noqa: BLE001
            result.complete = False
            result.errors.append(f"review failed: {type(exc).__name__}: {str(exc)[:300]}")
        return []

    def finish(
        self, plan: ScanPlan, analyses: list[FileAnalysis], started: float | None = None
    ) -> ScanResult:
        """Step 5: merge static and LLM findings into the final result."""
        result = plan.result
        llm_findings = [f for a in analyses for f in a.findings]
        result.rejected = [r.as_dict() for a in analyses for r in a.rejected]
        result.findings, result.duplicates_dropped = merge_findings(plan.static, llm_findings)
        result.static_findings = len(plan.static)
        result.llm_findings = len(llm_findings)
        result.tool_calls = self._toolbox.budget.tool_calls
        result.llm_calls = self._toolbox.budget.llm_calls
        if started is not None:
            result.seconds = round(time.monotonic() - started, 1)
        log.info(
            "scan finished",
            extra={
                "repo": result.repo,
                "complete": result.complete,
                "findings": len(result.findings),
                "tool_calls": result.tool_calls,
                "llm_calls": result.llm_calls,
            },
        )
        return result

    async def _static_analysis(
        self, repo: str, result: ScanResult, sources: set[str], only_files: list[str] | None
    ) -> list[Finding]:
        try:
            raw = await self._toolbox.run_all_analysers(repo)
        except BudgetExceeded:
            raise
        except Exception as exc:  # noqa: BLE001
            result.complete = False
            result.errors.append(f"static analysis failed: {str(exc)[:300]}")
            return []
        result.static_tools = list(raw.get("tools", []))
        if not raw.get("complete", False):
            result.complete = False
            failed = [t.get("tool") for t in result.static_tools if t.get("status") != "ok"]
            result.errors.append(f"static analysis incomplete: {failed}")
        findings = [Finding.model_validate(f) for f in raw.get("findings", [])]
        if only_files is not None:
            # diff scans keep only findings in the changed files (manifests included)
            keep = set(only_files)
            findings = [f for f in findings if f.file_path in keep]
        return findings

    async def _content_signals(self, repo: str, sources: set[str]) -> dict[str, set[str]]:
        signals: dict[str, set[str]] = {}
        for reason, _, pattern in CONTENT_SIGNALS:
            hits = await self._toolbox.search_code(repo, pattern, True)
            for hit in hits:
                if hit["file"] in sources:
                    signals.setdefault(hit["file"], set()).add(reason)
        return signals

    async def _read_for_review(self, repo: str, path: str) -> tuple[list[str], bool]:
        """Read a file page by page, stopping at the token limit."""
        lines: list[str] = []
        start = 1
        while True:
            page = parse_numbered(
                await self._toolbox.read_file(repo, path, start, start + PAGE_LINES - 1)
            )
            lines.extend(code for _, code in page)
            if len(page) < PAGE_LINES:
                break
            if count_tokens("\n".join(lines)) > self._limits.max_tokens_per_file:
                break
            start += PAGE_LINES
        truncated = False
        budget = self._limits.max_tokens_per_file
        if count_tokens("\n".join(lines)) > budget:
            truncated = True
            kept: list[str] = []
            used = 0
            for line in lines:
                used += count_tokens(line) + 1
                if used > budget:
                    break
                kept.append(line)
            lines = kept
        return lines, truncated

    @staticmethod
    def _flag_injection(path: str, lines: list[str], result: ScanResult) -> None:
        """Security event when scanned code addresses the reviewing model. The scan goes
        on: the file is still reviewed as untrusted data and the gate decides in code."""
        hits = find_injection(lines)
        if not hits:
            return
        from common.telemetry import record_security_event

        summary = summarize(hits)
        record_security_event("prompt_injection_suspected")
        result.security_events.append(
            {"type": "prompt_injection_suspected", "path": path, **summary}
        )
        log.warning(
            "security event: possible prompt injection in scanned code",
            extra={
                "event_type": "security",
                "security_event": "prompt_injection_suspected",
                "repo": result.repo,
                "path": path,
                **summary,
            },
        )

    async def _analyse_files(
        self,
        repo: str,
        selected: list[RankedFile],
        static: list[Finding],
        result: ScanResult,
    ) -> list[FileAnalysis]:
        analyst = LLMAnalyst(
            self._model,
            self._toolbox,
            repo,
            max_rounds=self._limits.max_tool_rounds_per_file,
            prompt_version=self._settings.scanner_prompt_version,
            rag_top_k=self._settings.rag_top_k,
        )
        semaphore = asyncio.Semaphore(self._limits.llm_concurrency)
        done: list[FileAnalysis] = []

        async def review(target: RankedFile) -> None:
            async with semaphore:
                truncated = False
                try:
                    lines, truncated = await self._read_for_review(repo, target.path)
                    if sum(1 for line in lines if line.strip()) < 3:
                        result.skipped.append({"path": target.path, "reason": "too short"})
                        return
                    self._flag_injection(target.path, lines, result)
                    file_static = [f for f in static if f.file_path == target.path]
                    analysis = await analyst.analyse(
                        target, lines, file_static, truncated=truncated
                    )
                except BudgetExceeded as exc:
                    analysis = FileAnalysis(path=target.path, error=f"budget: {exc}")
                except Exception as exc:  # noqa: BLE001 - one file must not sink the scan
                    analysis = FileAnalysis(
                        path=target.path, error=f"{type(exc).__name__}: {str(exc)[:300]}"
                    )
                done.append(analysis)
                entry = {
                    "path": analysis.path,
                    "findings": len(analysis.findings),
                    "rejected": len(analysis.rejected),
                    "rounds": analysis.rounds,
                    "tool_calls": analysis.tool_calls,
                }
                if truncated:
                    entry["truncated"] = True
                if analysis.error:
                    entry["error"] = analysis.error
                    result.complete = False
                    result.errors.append(f"{analysis.path}: {analysis.error}")
                result.analysed.append(entry)

        tasks = [asyncio.create_task(review(t)) for t in selected]
        remaining = max(1.0, self._toolbox.budget.remaining_seconds)
        _, pending = await asyncio.wait(tasks, timeout=remaining)
        if pending:
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            result.complete = False
            reviewed = {a.path for a in done}
            for target in selected:
                if target.path not in reviewed:
                    result.skipped.append({"path": target.path, "reason": "time budget"})
            result.errors.append(f"time budget reached; {len(pending)} files not reviewed")
        result.analysed.sort(key=lambda a: a["path"])
        return done
