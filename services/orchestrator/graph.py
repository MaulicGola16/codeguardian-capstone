"""The scan workflow as a LangGraph graph (project guide, Phase 8 and section 4.8).

    prepare_repo --(Send per file group)--> scan (parallel) --> validate_findings
      --> build_report --> validate_report
            approved:  full -> publish            pr -> decide_pr
            rejected:  retries left -> build_report      otherwise -> fail
    decide_pr: blocked by findings -> human_review (pauses for a reviewer) -> publish
               otherwise -> publish
    any node: error or time budget exceeded -> fail (fails closed)

Agents, MCP tools and stores are not part of the state: they are passed in through
``Deps`` when the graph is built, and the toolbox for a run is recreated on demand, so a
restarted process can resume a checkpointed run.
"""

from __future__ import annotations

import time
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

from langgraph.errors import GraphBubbleUp
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send, interrupt

from common.config import Settings, get_settings
from common.logging import get_logger
from common.models import Finding
from common.report import build_report as make_report
from services.code_validator_agent.validator import CodeValidator
from services.memory.history import record_scan, start_run
from services.memory.models import now
from services.memory.store import MemoryStore
from services.orchestrator.state import ScanBranch, ScanState
from services.orchestrator.storage import ReportStore
from services.pr_gate_agent.policy import Decision, decide
from services.report_validator_agent.agent import ReportValidator
from services.scanner_agent.agent import ScannerAgent, ScanPlan, ScanResult
from services.scanner_agent.merge import merge_findings
from services.scanner_agent.planner import RankedFile
from services.scanner_agent.toolbox import Toolbox

log = get_logger(__name__)

NODES = [
    "prepare_repo",
    "scan",
    "validate_findings",
    "build_report",
    "validate_report",
    "decide_pr",
    "human_review",
    "publish",
    "fail",
]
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
class Deps:
    model: Any
    memory: MemoryStore
    reports: ReportStore
    toolbox_factory: Callable[[str], Awaitable[Toolbox]]
    settings: Settings = field(default_factory=get_settings)
    judge_report: bool = False
    publisher: Callable[[ScanState], Awaitable[None]] | None = None  # GitHub (Phase 10)
    _toolboxes: dict[str, Toolbox] = field(default_factory=dict)

    async def toolbox(self, scan_id: str) -> Toolbox:
        if scan_id not in self._toolboxes:
            self._toolboxes[scan_id] = await self.toolbox_factory(scan_id)
        return self._toolboxes[scan_id]

    def release(self, scan_id: str) -> None:
        self._toolboxes.pop(scan_id, None)


def findings(items: list[dict] | None) -> list[Finding]:
    return [Finding.model_validate(f) for f in items or []]


def dump(items: list[Finding]) -> list[dict]:
    return [f.model_dump(mode="json") for f in items]


def expired(state: dict) -> bool:
    return bool(state.get("deadline")) and time.time() > state["deadline"]


def group_files(selected: list[RankedFile], groups: int) -> list[list[RankedFile]]:
    """Split the files chosen for review into at most `groups` groups by directory,
    balancing the number of files (riskiest files are spread first)."""
    if not selected:
        return []
    by_dir: dict[str, list[RankedFile]] = defaultdict(list)
    for r in selected:
        by_dir[str(PurePosixPath(r.path).parent)].append(r)
    buckets: list[list[RankedFile]] = [[] for _ in range(min(groups, len(selected)))]
    for _, files in sorted(by_dir.items(), key=lambda kv: -len(kv[1])):
        for r in files:
            min(buckets, key=len).append(r)
    return [b for b in buckets if b]


def corrupt_report(report: dict) -> dict:
    """Test-only fault: a fake file path and a wrong total, as in the Phase 8 checkpoint."""
    bad = {**report, "summary": {**report["summary"]}, "findings": list(report["findings"])}
    if bad["findings"]:
        bad["findings"][0] = {**bad["findings"][0], "file_path": "shop/payments_v2.py"}
    bad["summary"]["total"] = report["summary"]["total"] + 3
    return bad


def guarded(name: str, fn):
    """Fail closed: a node that raises or runs past the time budget routes to 'fail'."""

    async def node(state):
        if expired(state):
            return {"failed": True, "errors": [f"{name}: time budget exceeded"]}
        try:
            return await fn(state)
        except GraphBubbleUp:
            raise  # interrupts (human review) are control flow, not failures
        except Exception as exc:  # noqa: BLE001 - every failure must end in 'fail'
            log.exception("node failed", extra={"node": name})
            return {"failed": True, "errors": [f"{name}: {type(exc).__name__}: {str(exc)[:300]}"]}

    node.__name__ = name
    return node


def build_graph(deps: Deps, checkpointer=None):
    s = deps.settings

    async def prepare_repo(state: ScanState) -> dict:
        tb = await deps.toolbox(state["scan_id"])
        src = state.get("source") or {}
        if src.get("local"):
            info = await tb.import_local_repo(src["local"], state["repo"])
        else:
            info = await tb.clone_repo(src["url"], src.get("ref"), state["repo"])
        repo = info["repo_id"]
        start_run(deps.memory, repo, state["scan_id"])
        plan = await ScannerAgent(tb, deps.model, s).plan(repo, only_files=state.get("files"))
        groups = group_files(plan.selected, s.scan_groups)
        return {
            "repo": repo,
            "status": "running",
            "file_inventory": [r["path"] for r in plan.result.ranked],
            "static_findings": dump(plan.static),
            "scan_plan": plan.result.model_dump(mode="json"),
            "file_groups": [
                [
                    {"path": r.path, "language": r.language, "score": r.score, "reasons": r.reasons}
                    for r in g
                ]
                for g in groups
            ],
            "plan_complete": plan.result.complete,
            "errors": plan.result.errors,
        }

    async def scan(branch: ScanBranch) -> dict:
        if expired(branch):
            paths = [g["path"] for g in branch["group"]]
            return {
                "group_reports": [
                    {"files": paths, "complete": False, "errors": ["time budget exceeded"]}
                ]
            }
        tb = await deps.toolbox(branch["scan_id"])
        agent = ScannerAgent(tb, deps.model, s)
        partial = ScanResult(repo=branch["repo"], complete=True, findings=[], limits=agent.limits)
        targets = [
            RankedFile(g["path"], g["language"], g["score"], g["reasons"]) for g in branch["group"]
        ]
        analyses = await agent.review(
            branch["repo"], targets, findings(branch["static_findings"]), partial
        )
        return {
            "candidate_findings": [f.model_dump(mode="json") for a in analyses for f in a.findings],
            "group_reports": [
                {
                    "files": [t.path for t in targets],
                    "complete": partial.complete,
                    "analysed": partial.analysed,
                    "rejected": [r.as_dict() for a in analyses for r in a.rejected],
                    "errors": partial.errors,
                }
            ],
        }

    async def validate_findings(state: ScanState) -> dict:
        tb = await deps.toolbox(state["scan_id"])
        static = findings(state.get("static_findings"))
        merged, _ = merge_findings(static, findings(state.get("candidate_findings")))
        groups_ok = all(g["complete"] for g in state.get("group_reports", []))
        scan_ok = bool(state.get("plan_complete")) and groups_ok
        validation = await CodeValidator(
            tb, deps.model, deps.memory, concurrency=s.llm_concurrency
        ).validate(state["repo"], merged)
        complete = scan_ok and validation.complete
        changes = record_scan(
            deps.memory,
            state["repo"],
            state["scan_id"],
            validation.validated,
            suppressed=validation.suppressed,
            complete=complete,
            scanned_files=set(state["files"]) if state.get("files") is not None else None,
        )
        group_errors = [e for g in state.get("group_reports", []) for e in g.get("errors", [])]
        return {
            "scan_complete": complete,
            "validated_findings": dump(validation.validated),
            "suppressed_findings": dump(validation.suppressed),
            "validation": {
                "candidates": len(merged),
                "validated": len(validation.validated),
                "rejected": len(validation.rejected),
                "suppressed": len(validation.suppressed),
                "unverified": len(validation.unverified),
                "llm_calls": validation.llm_calls,
            },
            "changes": {k: v.value for k, v in changes.tags.items()},
            "fixed_findings": dump([r.finding for r in changes.fixed]),
            "errors": group_errors + validation.errors,
        }

    async def build_report(state: ScanState) -> dict:
        retry = state.get("retry_count", 0)
        excluded = list(state.get("excluded_findings", []))
        validated = findings(state.get("validated_findings"))
        if state.get("report_status") == "rejected":
            retry += 1
            # A defect in a report entry that differs from the validated finding was made
            # while building the report: rebuilding fixes it. A defect in an entry that
            # matches the validated finding is in the finding itself: leave it out.
            source = {f["id"]: f for f in state.get("validated_findings", [])}
            drafted = {f.get("id"): f for f in state.get("report_draft", {}).get("findings", [])}
            for d in state.get("report_defects", []):
                fid = d.get("finding_id")
                if (
                    d.get("level") == "error"
                    and d.get("check") in EXCLUDABLE
                    and fid
                    and fid in source
                    and drafted.get(fid) == source[fid]
                ):
                    excluded.append({"finding_id": fid, "reason": f"{d['check']}: {d['message']}"})
        drop = {e["finding_id"] for e in excluded}
        report = make_report(
            state["repo"],
            [f for f in validated if f.id not in drop],
            suppressed=findings(state.get("suppressed_findings")),
            scan_complete=bool(state.get("scan_complete")),
            changes=state.get("changes"),
            fixed=findings(state.get("fixed_findings")),
        ).model_dump(mode="json")
        fault = state.get("fault")
        if fault == "corrupt_report" or (fault == "corrupt_report_once" and retry == 0):
            report = corrupt_report(report)
        return {"report_draft": report, "retry_count": retry, "excluded_findings": excluded}

    async def validate_report(state: ScanState) -> dict:
        tb = await deps.toolbox(state["scan_id"])
        verdict = await ReportValidator(tb, deps.model if deps.judge_report else None).validate(
            state["report_draft"], state["repo"]
        )
        return {
            "report_status": "approved" if verdict.approved else "rejected",
            "report_defects": [d.model_dump(mode="json") for d in verdict.defects],
        }

    async def decide_pr(state: ScanState) -> dict:
        result = decide(
            findings(state.get("validated_findings")),
            scan_ok=bool(state.get("scan_complete")),
            report_ok=True,
        )
        return {
            "decision": {
                "decision": result.decision.value,
                "reasons": result.reasons,
                "blocking": [f.id for f in result.blocking],
                "warnings": [f.id for f in result.warnings],
                "counts": result.counts,
                "check_conclusion": result.check_conclusion,
                "review_event": result.review_event,
                "override": None,
            }
        }

    async def human_review(state: ScanState) -> dict:
        # Pause here until a reviewer answers (resumed with Command(resume=decision)).
        human = interrupt({"scan_id": state["scan_id"], "decision": state["decision"]}) or {}
        decision = dict(state["decision"])
        if human.get("action") == "override":
            decision.update(
                {
                    "decision": Decision.APPROVE.value,
                    "check_conclusion": "success",
                    "review_event": "APPROVE",
                    "reasons": [
                        *decision["reasons"],
                        f"Approved by reviewer override: {human.get('reason', '')}",
                    ],
                    "override": {**human, "at": now()},
                }
            )
        else:
            decision["reasons"] = [
                *decision["reasons"],
                f"Block confirmed by {human.get('reviewer', 'reviewer')}.",
            ]
        return {"decision": decision, "human_decision": human, "status": "running"}

    async def publish(state: ScanState) -> dict:
        report = dict(state["report_draft"])
        if state.get("decision"):
            report["decision"] = state["decision"]
        report["scan_id"] = state["scan_id"]
        uri = deps.reports.save(state["scan_id"], report)
        if deps.publisher:
            await deps.publisher(state)
        _save_run(state, complete=bool(state.get("scan_complete")), report=report)
        deps.release(state["scan_id"])
        return {"report_uri": uri, "status": "completed"}

    async def fail(state: ScanState) -> dict:
        update: dict = {"status": "failed", "failed": True}
        if state.get("mode") == "pr":
            result = decide(
                [],
                scan_ok=False,
                error="; ".join(state.get("errors", [])[-1:]) or "workflow failed",
            )
            update["decision"] = {
                "decision": result.decision.value,
                "reasons": result.reasons,
                "check_conclusion": result.check_conclusion,
                "review_event": result.review_event,
                "override": None,
            }
            if deps.publisher:
                await deps.publisher({**state, **update})
        if state.get("report_status") == "rejected":
            update["errors"] = [f"report rejected after {state.get('retry_count', 0)} rebuild(s)"]
        try:
            _save_run({**state, **update}, complete=False, report=None)
        except Exception:  # noqa: BLE001 - memory outage must not mask the failure
            log.exception("could not record failed run")
        deps.release(state["scan_id"])
        return update

    def _save_run(state: dict, *, complete: bool, report: dict | None) -> None:
        from services.memory.models import RunRecord

        v = state.get("validation") or {}
        summary = (report or {}).get("summary") or {}
        deps.memory.save_run(
            RunRecord(
                id=state["scan_id"],
                repo=state.get("repo", "unknown"),
                started_at=state.get("started_at", now()),
                finished_at=now(),
                complete=complete,
                candidates=v.get("candidates", 0),
                validated=v.get("validated", 0),
                rejected=v.get("rejected", 0),
                suppressed=v.get("suppressed", 0),
                new=summary.get("new", 0),
                existing=summary.get("existing", 0),
                fixed=summary.get("fixed", 0),
                report_id=(report or {}).get("report_id"),
                errors=list(state.get("errors", []))[-20:],
            )
        )

    # ------------------------------------------------------------- routing

    def after_prepare(state: ScanState):
        if state.get("failed") or expired(state):
            return "fail"
        groups = state.get("file_groups") or []
        if not groups:
            return "validate_findings"
        return [
            Send(
                "scan",
                {
                    "scan_id": state["scan_id"],
                    "repo": state["repo"],
                    "group": g,
                    "static_findings": [
                        f
                        for f in state["static_findings"]
                        if f["file_path"] in {x["path"] for x in g}
                    ],
                    "deadline": state.get("deadline", 0),
                },
            )
            for g in groups
        ]

    def ok_or_fail(next_node: str):
        def route(state: ScanState) -> str:
            return "fail" if state.get("failed") or expired(state) else next_node

        return route

    def after_report_check(state: ScanState) -> str:
        if state.get("failed") or expired(state):
            return "fail"
        if state.get("report_status") == "approved":
            return "decide_pr" if state.get("mode") == "pr" else "publish"
        return "build_report" if state.get("retry_count", 0) < s.report_max_retries else "fail"

    def after_decision(state: ScanState) -> str:
        if state.get("failed"):
            return "fail"
        d = state.get("decision") or {}
        if d.get("decision") == Decision.BLOCK.value and d.get("blocking"):
            return "human_review"  # blocked by findings: a reviewer may override
        return "publish"

    g = StateGraph(ScanState)
    for name, fn in [
        ("prepare_repo", prepare_repo),
        ("validate_findings", validate_findings),
        ("build_report", build_report),
        ("validate_report", validate_report),
        ("decide_pr", decide_pr),
        ("human_review", human_review),
        ("publish", publish),
    ]:
        g.add_node(name, guarded(name, fn))
    g.add_node("scan", scan)  # branch failures are reported in group_reports
    g.add_node("fail", fail)

    g.add_edge(START, "prepare_repo")
    g.add_conditional_edges("prepare_repo", after_prepare, ["scan", "validate_findings", "fail"])
    g.add_edge("scan", "validate_findings")
    g.add_conditional_edges(
        "validate_findings", ok_or_fail("build_report"), ["build_report", "fail"]
    )
    g.add_conditional_edges(
        "build_report", ok_or_fail("validate_report"), ["validate_report", "fail"]
    )
    g.add_conditional_edges(
        "validate_report", after_report_check, ["decide_pr", "publish", "build_report", "fail"]
    )
    g.add_conditional_edges("decide_pr", after_decision, ["human_review", "publish", "fail"])
    g.add_conditional_edges("human_review", ok_or_fail("publish"), ["publish", "fail"])
    g.add_edge("publish", END)
    g.add_edge("fail", END)
    return g.compile(checkpointer=checkpointer)


__all__ = ["Deps", "NODES", "ScanPlan", "build_graph", "group_files"]
