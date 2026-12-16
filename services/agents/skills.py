"""Agent skills: each takes and returns plain JSON, so the same code runs in-process or
behind an A2A endpoint.

    scanner-agent           plan_scan, scan_files, scan_diff
    validator-agent         validate_findings
    report-agent            build_report
    report-validator-agent  validate_report
    pr-gate-agent           decide_pr, publish_result
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from common.config import Settings, get_settings
from common.models import Finding
from common.report import build_report as make_report
from services.code_validator_agent.validator import CodeValidator
from services.pr_gate_agent.policy import decide
from services.report_validator_agent.agent import ReportValidator
from services.scanner_agent.agent import ScannerAgent, ScanResult
from services.scanner_agent.merge import merge_findings
from services.scanner_agent.planner import RankedFile, group_files
from services.scanner_agent.toolbox import Toolbox

# Report defects the report builder corrects by leaving the finding out.
EXCLUDABLE = {
    "path_not_found",
    "line_out_of_range",
    "evidence_mismatch",
    "invalid_finding",
    "missing_fields",
    "bad_cwe",
    "bad_owasp",
}


@dataclass
class Runtime:
    """What a skill may use. Each call gets a fresh toolbox (with its own budget)."""

    settings: Settings = field(default_factory=get_settings)
    model_factory: Callable[[], Any] | None = None
    memory_factory: Callable[[], Any] | None = None
    toolbox_factory: Callable[[], Awaitable[Toolbox]] | None = None
    github_factory: Callable[[], Any] | None = None
    _model: Any = None
    _memory: Any = None

    @property
    def model(self):
        if self._model is None and self.model_factory:
            self._model = self.model_factory()
        return self._model

    @property
    def memory(self):
        if self._memory is None and self.memory_factory:
            self._memory = self.memory_factory()
        return self._memory

    def github(self):
        if self.github_factory is None:
            raise RuntimeError("this agent has no github-mcp connection")
        return self.github_factory()

    async def toolbox(self) -> Toolbox:
        if self.toolbox_factory is None:
            raise RuntimeError("this agent has no MCP toolbox")
        return await self.toolbox_factory()


def findings(items: list[dict] | None) -> list[Finding]:
    return [Finding.model_validate(f) for f in items or []]


def dump(items: list[Finding]) -> list[dict]:
    return [f.model_dump(mode="json") for f in items]


def _ranked(items: list[dict]) -> list[RankedFile]:
    return [
        RankedFile(g["path"], g["language"], int(g["score"]), list(g["reasons"])) for g in items
    ]


def _ranked_dump(items: list[RankedFile]) -> list[dict]:
    return [
        {"path": r.path, "language": r.language, "score": r.score, "reasons": r.reasons}
        for r in items
    ]


async def _toolbox(p: dict, rt: Runtime) -> Toolbox:
    """A toolbox whose LLM token budget is what is left of the scan's budget."""
    tb = await rt.toolbox()
    if p.get("max_tokens") is not None and hasattr(tb, "budget"):
        tb.budget.max_tokens = max(0, int(p["max_tokens"]))
    return tb


def _usage(tb) -> dict:
    budget = getattr(tb, "budget", None)
    return budget.usage() if budget is not None and hasattr(budget, "usage") else {}


# ------------------------------------------------------------------ scanner-agent


async def plan_scan(p: dict, rt: Runtime) -> dict:
    """Import or clone the repository, inventory it, run static analysis once and rank the
    files; return the files for LLM review split into groups for parallel scanning."""
    tb = await _toolbox(p, rt)
    source = p.get("source") or {}
    if source.get("local"):
        info = await tb.import_local_repo(source["local"], p["repo"])
    elif source.get("url"):
        info = await tb.clone_repo(source["url"], source.get("ref"), p["repo"])
    else:
        info = {"repo_id": p["repo"]}
    repo = info["repo_id"]
    files = p.get("files")
    neighbours: list[str] = []
    if files is not None and p.get("diff"):
        neighbours = await _neighbours(tb, repo, files, p["diff"])
        files = [*files, *neighbours]
    plan = await ScannerAgent(tb, rt.model, rt.settings).plan(repo, only_files=files)
    expected = p.get("expected_commit")
    commit = str(info.get("commit") or "")
    if expected and re.fullmatch(r"[0-9a-f]{40}", commit) and commit != expected:
        plan.result.complete = False
        plan.result.errors.append(
            f"branch moved: scanned {info['commit'][:12]}, pull request head is {expected[:12]}"
        )
    groups = group_files(plan.selected, int(p.get("groups") or rt.settings.scan_groups))
    return {
        "repo": repo,
        "commit": info.get("commit"),
        "scanned_files": files,
        "neighbours": neighbours,
        "static_findings": dump(plan.static),
        "scan_plan": plan.result.model_dump(mode="json"),
        "file_groups": [_ranked_dump(g) for g in groups],
        "plan_complete": plan.result.complete,
        "errors": plan.result.errors,
        "usage": _usage(tb),
    }


MAX_NEIGHBOUR_FUNCTIONS = 8
MAX_NEIGHBOURS = 10


async def _neighbours(tb, repo: str, files: list[str], diff: str) -> list[str]:
    """Files that call functions the diff changed (scanned too, since they may break)."""
    from services.scanner_agent.planner import changed_functions, source_files

    names = sorted({n for fns in changed_functions(diff).values() for n in fns})
    found: list[str] = []
    for name in names[:MAX_NEIGHBOUR_FUNCTIONS]:
        hits = await tb.search_code(repo, rf"\b{name}\(", True)
        for path in source_files(sorted({h["file"] for h in hits})):
            if path not in files and path not in found:
                found.append(path)
    return found[:MAX_NEIGHBOURS]


async def scan_files(p: dict, rt: Runtime) -> dict:
    """LLM review of one group of files (one parallel branch)."""
    tb = await _toolbox(p, rt)
    agent = ScannerAgent(tb, rt.model, rt.settings)
    partial = ScanResult(repo=p["repo"], complete=True, findings=[], limits=agent.limits)
    targets = _ranked(p["group"])
    analyses = await agent.review(p["repo"], targets, findings(p.get("static_findings")), partial)
    return {
        "candidate_findings": [f.model_dump(mode="json") for a in analyses for f in a.findings],
        "group_report": {
            "files": [t.path for t in targets],
            "complete": partial.complete,
            "analysed": partial.analysed,
            "rejected": [r.as_dict() for a in analyses for r in a.rejected],
            "errors": partial.errors,
            "security_events": partial.security_events,
        },
        "usage": _usage(tb),
    }


async def scan_diff(p: dict, rt: Runtime) -> dict:
    """Scan only the given (changed) files end to end: plan, review, merge."""
    tb = await _toolbox(p, rt)
    result = await ScannerAgent(tb, rt.model, rt.settings).scan(p["repo"], only_files=p["files"])
    return {
        "findings": dump(result.findings),
        "complete": result.complete,
        "errors": result.errors,
        "security_events": result.security_events,
        "usage": _usage(tb),
    }


# ------------------------------------------------------------------ validator-agent


async def validate_findings(p: dict, rt: Runtime) -> dict:
    """Merge static and LLM candidates, then confirm or reject each one."""
    tb = await _toolbox(p, rt)
    merged, _ = merge_findings(
        findings(p.get("static_findings")), findings(p.get("candidate_findings"))
    )
    validator = CodeValidator(tb, rt.model, rt.memory, concurrency=rt.settings.llm_concurrency)
    v = await validator.validate(p["repo"], merged, memory_repo=p.get("memory_repo"))
    return {
        "complete": v.complete,
        "validated": dump(v.validated),
        "suppressed": dump(v.suppressed),
        "unverified": dump(v.unverified),
        "stats": {
            "candidates": len(merged),
            "validated": len(v.validated),
            "rejected": len(v.rejected),
            "suppressed": len(v.suppressed),
            "unverified": len(v.unverified),
            "llm_calls": v.llm_calls,
        },
        "errors": v.errors,
        "usage": _usage(tb),
    }


# ------------------------------------------------------------------ report-agent


async def build_report(p: dict, rt: Runtime) -> dict:
    """Build the report draft. On a rebuild (previous draft + its defects), a defect in a
    report entry that differs from the validated finding is fixed by rebuilding; a defect
    in an entry that matches the validated finding leaves that finding out."""
    excluded = list(p.get("excluded") or [])
    validated = p.get("validated") or []
    source = {f["id"]: f for f in validated}
    drafted = {f.get("id"): f for f in (p.get("previous_draft") or {}).get("findings", [])}
    for d in p.get("defects") or []:
        fid = d.get("finding_id")
        if (
            d.get("level") == "error"
            and d.get("check") in EXCLUDABLE
            and fid in source
            and drafted.get(fid) == source[fid]
            and fid not in {e["finding_id"] for e in excluded}
        ):
            excluded.append({"finding_id": fid, "reason": f"{d['check']}: {d['message']}"})
    drop = {e["finding_id"] for e in excluded}
    report = make_report(
        p["repo"],
        [f for f in findings(validated) if f.id not in drop],
        suppressed=findings(p.get("suppressed")),
        scan_complete=bool(p.get("scan_complete")),
        changes=p.get("changes"),
        fixed=findings(p.get("fixed")),
    )
    return {"report": report.model_dump(mode="json"), "excluded": excluded}


# ------------------------------------------------------------------ report-validator-agent


async def validate_report(p: dict, rt: Runtime) -> dict:
    tb = await _toolbox(p, rt)
    if rt.settings.report_validator_backend == "foundry":
        from services.foundry.report_validator import FoundryReportValidator

        verdict = await FoundryReportValidator(tb, settings=rt.settings).validate(
            p["report"], p["repo"]
        )
        return {**verdict, "usage": _usage(tb)}
    model = rt.model if p.get("judge") else None
    verdict = await ReportValidator(tb, model).validate(p["report"], p["repo"])
    return {
        "approved": verdict.approved,
        "defects": [d.model_dump(mode="json") for d in verdict.defects],
        "llm_calls": verdict.llm_calls,
        "usage": _usage(tb),
    }


# ------------------------------------------------------------------ pr-gate-agent


async def decide_pr(p: dict, rt: Runtime) -> dict:
    from services.pr_gate_agent.scope import ChangeScope

    result = decide(
        findings(p.get("findings")),
        scan_ok=bool(p.get("scan_ok")),
        report_ok=bool(p.get("report_ok", True)),
        error=p.get("error"),
        scope=ChangeScope.from_pr(p.get("changed_files"), p.get("diff")),
    )
    return {
        "decision": result.decision.value,
        "reasons": result.reasons,
        "blocking": [f.id for f in result.blocking],
        "warnings": [f.id for f in result.warnings],
        "pre_existing": [f.id for f in result.pre_existing],
        "counts": result.counts,
        "check_conclusion": result.check_conclusion,
        "review_event": result.review_event,
        "override": None,
    }


async def publish_result(p: dict, rt: Runtime) -> dict:
    """Post the decision on the pull request (check run or status, and review)."""
    from services.pr_gate_agent.publisher import publish_decision

    if not p.get("pr") or not p["pr"].get("number"):
        return {"published": False, "reason": "not a GitHub pull request"}
    return await publish_decision(
        rt.github(), p["pr"], p["decision"], p.get("findings", []), p.get("report_url")
    )


SKILLS: dict[str, dict[str, Callable[[dict, Runtime], Awaitable[dict]]]] = {
    "scanner-agent": {"plan_scan": plan_scan, "scan_files": scan_files, "scan_diff": scan_diff},
    "validator-agent": {"validate_findings": validate_findings},
    "report-agent": {"build_report": build_report},
    "report-validator-agent": {"validate_report": validate_report},
    "pr-gate-agent": {"decide_pr": decide_pr, "publish_result": publish_result},
}
