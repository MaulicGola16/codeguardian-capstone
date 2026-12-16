"""The scan workflow as a LangGraph graph (project guide, Phase 8 and section 4.8).

    prepare_repo --(Send per file group)--> scan (parallel) --> validate_findings
      --> build_report --> validate_report
            approved:  full -> publish            pr -> decide_pr
            rejected:  retries left -> build_report      otherwise -> fail
    decide_pr --> publish (PR: check run or status and review on GitHub)
    publish: PR blocked by findings -> human_review (pauses for an authorised reviewer)
             -> publish again with the override; otherwise END
    any node: error or time budget exceeded -> fail (fails closed)

The nodes call the agents through an ``AgentGateway``: in-process, or over A2A when
A2A_ENABLED is set (Phase 9). Every call carries the scan id as correlation id and is
recorded in ``trace``. The Orchestrator keeps the parts that must work when an agent is
down: memory (runs, history), the time budget and the fail-closed decision.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from langgraph.errors import GraphBubbleUp
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send, interrupt

from common import telemetry
from common.config import Settings, get_settings
from common.errors import CodedError, ErrorCode, classify
from common.logging import get_logger
from common.models import Finding
from services.agents.gateway import AgentGateway
from services.memory.history import record_scan, start_run
from services.memory.models import RunRecord, now
from services.memory.store import MemoryStore
from services.orchestrator.state import ScanBranch, ScanState
from services.orchestrator.storage import ReportStore
from services.pr_gate_agent.policy import Decision, decide
from services.pr_gate_agent.publisher import GitHubTools, publish_failure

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


@dataclass
class Deps:
    agents: AgentGateway
    memory: MemoryStore
    reports: ReportStore
    settings: Settings = field(default_factory=get_settings)
    judge_report: bool = False
    github: GitHubTools | None = None  # the Orchestrator's own github-mcp connection

    def report_url(self, scan_id: str) -> str | None:
        base = (self.settings.public_base_url or "").rstrip("/")
        return f"{base}/ui/#/scan/{scan_id}" if base else None


def findings(items: list[dict] | None) -> list[Finding]:
    return [Finding.model_validate(f) for f in items or []]


def expired(state: dict) -> bool:
    return bool(state.get("deadline")) and time.time() > state["deadline"]


LLM_SKILLS = {"scan_files", "scan_diff", "validate_findings", "validate_report"}


def tokens_used(state: dict) -> int:
    """LLM tokens spent so far in this scan, from the usage recorded on each hop."""
    return sum(
        int(u.get("input_tokens", 0)) + int(u.get("output_tokens", 0))
        for u in (h.get("usage") or {} for h in state.get("trace", []))
    )


def usage_totals(state: dict) -> dict:
    total = {"input_tokens": 0, "output_tokens": 0, "llm_calls": 0, "tool_calls": 0}
    for h in state.get("trace", []):
        for k in total:
            total[k] += int((h.get("usage") or {}).get(k, 0))
    return total


def report_context(state: dict, s: Settings) -> dict:
    """What the published report needs beyond the validated draft (report specification,
    sections 2 and 9 and the appendix): scope and method, validation record, settings."""
    plan = state.get("scan_plan") or {}
    return {
        "mode": state.get("mode", "full"),
        "pr": state.get("pr"),
        "scope": {
            "files_total": plan.get("files_total"),
            "source_files": plan.get("source_files"),
            "scanned_files": state.get("scanned_files"),
            "reviewed_by_llm": [f["path"] for g in state.get("file_groups") or [] for f in g],
            "skipped": plan.get("skipped", []),
            "static_tools": plan.get("static_tools", []),
            "limits": plan.get("limits") or {},
        },
        "validation": {
            "code_validation": state.get("validation") or {},
            "report_validation": {
                "status": state.get("report_status"),
                "rebuilds": state.get("retry_count", 0),
                "defects": state.get("report_defects", []),
            },
        },
        "config": {
            "model": s.chat_deployment,
            "scanner_prompt_version": s.scanner_prompt_version,
            "rag_top_k": s.rag_top_k,
            "gate_scope": s.gate_scope,
            "max_tokens_per_scan": s.max_tokens_per_scan,
        },
    }


# PR gate decision -> cg.pr.decisions value (section 7.3)
GATE_METRIC = {"approve": "approve", "approve_with_warnings": "warn", "block": "block"}


def ms_since_start(state: dict) -> float | None:
    from datetime import datetime

    try:
        started = datetime.fromisoformat(state.get("started_at") or "")
        return (datetime.fromisoformat(now()) - started).total_seconds() * 1000
    except ValueError:
        return None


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
        with telemetry.span(
            f"workflow.node.{name}",
            node=name,
            scan_id=state.get("scan_id"),
            retry_count=state.get("retry_count", 0),
        ) as sp:
            if expired(state):
                code = ErrorCode.SCAN_TIMEOUT
                sp.set_attribute("cg.error_code", str(code))
                return {
                    "failed": True,
                    "error_code": str(code),
                    "failed_step": name,
                    "errors": [f"{name}: time budget exceeded [{code}]"],
                }
            try:
                return await fn(state)
            except GraphBubbleUp:
                raise  # interrupts (human review) are control flow, not failures
            except Exception as exc:  # noqa: BLE001 - every failure must end in 'fail'
                code = classify(exc)
                sp.record_exception(exc)
                sp.set_attribute("cg.error_code", str(code))
                from opentelemetry.trace import Status, StatusCode

                sp.set_status(Status(StatusCode.ERROR, str(code)))
                telemetry.record_error(code)
                log.warning(
                    "node failed",
                    extra={
                        "node": name,
                        "step": name,
                        "error_code": str(code),
                        "error": str(exc)[:300],
                    },
                )
                return {
                    "failed": True,
                    "error_code": str(code),
                    "failed_step": name,
                    "errors": [f"{name}: [{code}] {type(exc).__name__}: {str(exc)[:300]}"],
                }

    node.__name__ = name
    return node


def build_graph(deps: Deps, checkpointer=None):
    s = deps.settings

    async def call(
        state: dict, agent: str, skill: str, payload: dict, *, max_tokens: int | None = None
    ) -> tuple[dict, dict]:
        """Call an agent with what is left of the scan's token budget; the hop (kept in
        the run's trace) records the call's token usage."""
        if max_tokens is None:
            max_tokens = s.max_tokens_per_scan - tokens_used(state)
        if skill in LLM_SKILLS and max_tokens <= 0:
            raise CodedError(
                ErrorCode.BUDGET_EXCEEDED,
                f"token budget of {s.max_tokens_per_scan} per scan used up",
            )
        result, hop = await deps.agents.call(
            agent, skill, {**payload, "max_tokens": max_tokens}, state["scan_id"]
        )
        usage = result.get("usage") or {}
        telemetry.record_step(agent, skill, hop.ms)
        log.info(
            "agent.step.finished",
            extra={
                "agent": agent,
                "step": skill,
                "duration_ms": hop.ms,
                "tokens_in": int(usage.get("input_tokens", 0)),
                "tokens_out": int(usage.get("output_tokens", 0)),
                "scan_id": state["scan_id"],
            },
        )
        return result, {
            **hop.as_dict(),
            "via": deps.agents.mode,
            "at": now(),
            "usage": result.get("usage") or {},
        }

    def memory_repo(state: dict) -> str:
        return state.get("memory_repo") or state["repo"]

    async def prepare_repo(state: ScanState) -> dict:
        pr = state.get("pr") or {}
        plan, hop = await call(
            state,
            "scanner-agent",
            "plan_scan",
            {
                "repo": state["repo"],
                "source": state.get("source"),
                "files": state.get("files"),
                "groups": s.scan_groups,
                "diff": state.get("diff"),
                "expected_commit": pr.get("head_sha"),
            },
        )
        start_run(deps.memory, memory_repo(state), state["scan_id"])
        return {
            "repo": plan["repo"],
            "scanned_files": plan.get("scanned_files"),
            "status": "running",
            "file_inventory": [r["path"] for r in plan["scan_plan"].get("ranked", [])],
            "static_findings": plan["static_findings"],
            "scan_plan": plan["scan_plan"],
            "file_groups": plan["file_groups"],
            "plan_complete": plan["plan_complete"],
            "errors": plan["errors"],
            "trace": [hop],
        }

    async def scan(branch: ScanBranch) -> dict:
        paths = [g["path"] for g in branch["group"]]
        if expired(branch):
            return {
                "group_reports": [
                    {"files": paths, "complete": False, "errors": ["time budget exceeded"]}
                ]
            }
        try:
            result, hop = await call(
                branch,
                "scanner-agent",
                "scan_files",
                {
                    "repo": branch["repo"],
                    "group": branch["group"],
                    "static_findings": branch["static_findings"],
                },
                max_tokens=branch.get("max_tokens"),
            )
        except Exception as exc:  # noqa: BLE001 - a lost branch makes the scan incomplete
            return {
                "group_reports": [
                    {"files": paths, "complete": False, "errors": [f"scan branch: {exc}"[:400]]}
                ],
                "errors": [f"scan: {exc}"[:400]],
            }
        return {
            "candidate_findings": result["candidate_findings"],
            "group_reports": [result["group_report"]],
            "trace": [hop],
        }

    async def validate_findings(state: ScanState) -> dict:
        groups_ok = all(g["complete"] for g in state.get("group_reports", []))
        scan_ok = bool(state.get("plan_complete")) and groups_ok
        v, hop = await call(
            state,
            "validator-agent",
            "validate_findings",
            {
                "repo": state["repo"],
                "static_findings": state.get("static_findings", []),
                "candidate_findings": state.get("candidate_findings", []),
                "memory_repo": memory_repo(state),
            },
        )
        complete = scan_ok and v["complete"]
        scanned = state.get("scanned_files")
        changes = record_scan(
            deps.memory,
            memory_repo(state),
            state["scan_id"],
            findings(v["validated"]),
            suppressed=findings(v["suppressed"]),
            complete=complete,
            scanned_files=set(scanned) if scanned is not None else None,
        )
        group_errors = [e for g in state.get("group_reports", []) for e in g.get("errors", [])]
        return {
            "scan_complete": complete,
            "validated_findings": v["validated"],
            "suppressed_findings": v["suppressed"],
            "validation": v["stats"],
            "changes": {k: t.value for k, t in changes.tags.items()},
            "fixed_findings": [r.finding.model_dump(mode="json") for r in changes.fixed],
            "errors": group_errors + v["errors"],
            "trace": [hop],
        }

    async def build_report(state: ScanState) -> dict:
        rebuild = state.get("report_status") == "rejected"
        retry = state.get("retry_count", 0) + (1 if rebuild else 0)
        if rebuild:
            telemetry.record_retry("report", str(ErrorCode.VALIDATION_FAILED))
        result, hop = await call(
            state,
            "report-agent",
            "build_report",
            {
                "repo": state["repo"],
                "validated": state.get("validated_findings", []),
                "suppressed": state.get("suppressed_findings", []),
                "changes": state.get("changes", {}),
                "fixed": state.get("fixed_findings", []),
                "scan_complete": bool(state.get("scan_complete")),
                "excluded": state.get("excluded_findings", []),
                "previous_draft": state.get("report_draft") if rebuild else None,
                "defects": state.get("report_defects", []) if rebuild else [],
            },
        )
        report = result["report"]
        fault = state.get("fault")
        if fault == "corrupt_report" or (fault == "corrupt_report_once" and retry == 0):
            report = corrupt_report(report)
        return {
            "report_draft": report,
            "retry_count": retry,
            "excluded_findings": result["excluded"],
            "trace": [hop],
        }

    async def validate_report(state: ScanState) -> dict:
        verdict, hop = await call(
            state,
            "report-validator-agent",
            "validate_report",
            {
                "report": state["report_draft"],
                "repo": state["repo"],
                "judge": deps.judge_report,
            },
        )
        telemetry.record_report_validation(bool(verdict["approved"]))
        return {
            "report_status": "approved" if verdict["approved"] else "rejected",
            "report_defects": verdict["defects"],
            "trace": [hop],
        }

    async def decide_pr(state: ScanState) -> dict:
        decision, hop = await call(
            state,
            "pr-gate-agent",
            "decide_pr",
            {
                "findings": state.get("validated_findings", []),
                "scan_ok": bool(state.get("scan_complete")),
                "report_ok": True,
                # diff-aware gating: block only on findings in the lines the PR changed
                "changed_files": state.get("files") if s.gate_scope == "changed" else None,
                "diff": state.get("diff") if s.gate_scope == "changed" else None,
            },
        )
        telemetry.record_pr_decision(
            GATE_METRIC.get(decision.get("decision"), "block"), ms_since_start(state)
        )
        return {"decision": decision, "trace": [hop]}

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
            telemetry.record_pr_decision("override")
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
        report["trace"] = state.get("trace", [])
        report["usage"] = usage_totals(state)
        report.update(report_context(state, s))
        uri = deps.reports.save(state["scan_id"], report)
        hops = []
        if state.get("mode") == "pr":
            _, hop = await call(
                state,
                "pr-gate-agent",
                "publish_result",
                {
                    "pr": state.get("pr"),
                    "decision": state.get("decision"),
                    "findings": state.get("validated_findings", []),
                    "report_url": deps.report_url(state["scan_id"]),
                },
            )
            hops.append(hop)
        _save_run(state, complete=bool(state.get("scan_complete")), report=report)
        summary = report.get("summary") or {}
        telemetry.record_changes(
            summary.get("new", 0), summary.get("existing", 0), summary.get("fixed", 0)
        )
        changes = report.get("changes") or {}
        for f in report.get("findings", []):  # identifiers only, never code (section 7.12)
            log.info(
                "finding.reported",
                extra={
                    "scan_id": state["scan_id"],
                    "finding_id": f.get("id"),
                    "file": f.get("file_path"),
                    "severity": f.get("severity"),
                    "category": f.get("category"),
                    "change": changes.get(f.get("id"), ""),
                    "repository": state.get("memory_repo") or state.get("repo"),
                },
            )
        return {"report_uri": uri, "status": "completed", "trace": hops}

    async def fail(state: ScanState) -> dict:
        update: dict = {"status": "failed", "failed": True}
        code = state.get("error_code")
        if state.get("report_status") == "rejected":
            code = str(ErrorCode.VALIDATION_FAILED)
            update["failed_step"] = "validate_report"
        elif not code:
            code = str(classify("; ".join(state.get("errors", [])[-1:])))
        update["error_code"] = code
        telemetry.record_error(code)
        log.error(
            "scan.failed",
            extra={
                "scan_id": state.get("scan_id"),
                "error_code": code,
                "step": state.get("failed_step") or update.get("failed_step"),
            },
        )
        if state.get("mode") == "pr":
            # decided here, not by pr-gate-agent: the failure may be that agent being down
            reason = "; ".join(state.get("errors", [])[-1:]) or "workflow failed"
            result = decide([], scan_ok=False, error=reason)
            update["decision"] = {
                "decision": result.decision.value,
                "reasons": result.reasons,
                "check_conclusion": result.check_conclusion,
                "review_event": result.review_event,
                "override": None,
            }
            telemetry.record_pr_decision("fail_closed", ms_since_start(state))
            pr = state.get("pr") or {}
            if deps.github and pr.get("number"):
                try:
                    await publish_failure(deps.github, pr, reason)
                except Exception as exc:  # noqa: BLE001 - GitHub may be the failure
                    log.warning("could not post failure to GitHub", extra={"error": str(exc)})
        if state.get("report_status") == "rejected":
            update["errors"] = [f"report rejected after {state.get('retry_count', 0)} rebuild(s)"]
        try:
            _save_run({**state, **update}, complete=False, report=None)
        except Exception:  # noqa: BLE001 - memory outage must not mask the failure
            log.exception("could not record failed run")
        return update

    def _save_run(state: dict, *, complete: bool, report: dict | None) -> None:
        v = state.get("validation") or {}
        summary = (report or {}).get("summary") or {}
        deps.memory.save_run(
            RunRecord(
                id=state["scan_id"],
                repo=state.get("memory_repo") or state.get("repo", "unknown"),
                pr=state.get("pr"),
                decision=state.get("decision"),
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
                error_code=state.get("error_code"),
                failed_step=state.get("failed_step"),
            )
        )
        if state.get("human_decision") is None:  # count each scan once, not again on override
            _record_metrics(state, complete=complete, report=report)

    def _record_metrics(state: dict, *, complete: bool, report: dict | None) -> None:
        from datetime import datetime

        try:
            started = datetime.fromisoformat(state.get("started_at", now()))
            seconds = (datetime.fromisoformat(now()) - started).total_seconds()
        except ValueError:
            seconds = 0.0
        if report is not None:
            status = "ok"
        elif state.get("error_code") == str(ErrorCode.SCAN_TIMEOUT):
            status = "timeout"
        else:
            status = "failed"
        u = usage_totals(state)
        telemetry.record_scan(
            mode=state.get("mode", "full"),
            status=status,
            decision=(state.get("decision") or {}).get("decision"),
            seconds=seconds,
            findings=(report or {}).get("findings", []),
            rejected=int((state.get("validation") or {}).get("rejected", 0)),
            tokens=u["input_tokens"] + u["output_tokens"],
        )
        log.info(
            "scan.completed" if report is not None else "scan.finished_failed",
            extra={
                "scan_id": state.get("scan_id"),
                "mode": state.get("mode", "full"),
                "duration_ms": round(seconds * 1000),
                "status": status,
            },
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
                    "max_tokens": (s.max_tokens_per_scan - tokens_used(state)) // len(groups),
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

    def after_publish(state: ScanState):
        if state.get("failed"):
            return "fail"
        d = state.get("decision") or {}
        if (
            state.get("mode") == "pr"
            and d.get("decision") == Decision.BLOCK.value
            and d.get("blocking")
            and state.get("human_decision") is None
        ):
            return "human_review"  # result is on GitHub; an authorised reviewer may override
        return END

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

    async def traced_scan(branch: ScanBranch) -> dict:
        with telemetry.span(
            "workflow.node.scan",
            node="scan",
            scan_id=branch["scan_id"],
            files_count=len(branch["group"]),
        ):
            return await scan(branch)

    g.add_node("scan", traced_scan)  # branch failures are reported in group_reports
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
    g.add_conditional_edges("decide_pr", ok_or_fail("publish"), ["publish", "fail"])
    g.add_conditional_edges("human_review", ok_or_fail("publish"), ["publish", "fail"])
    g.add_conditional_edges("publish", after_publish, ["human_review", "fail", END])
    g.add_edge("fail", END)
    return g.compile(checkpointer=checkpointer)


__all__ = ["NODES", "Deps", "build_graph", "corrupt_report"]
