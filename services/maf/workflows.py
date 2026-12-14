"""The scan pipeline as Microsoft Agent Framework workflows (Phase 11B).

    sequential:  scan --> validate --> gate
    concurrent:  prepare --(fan-out)--> security_scan  --(fan-in)--> merge --> validate --> gate
                                    \\-> quality_scan  -/

security_scan runs Semgrep, Bandit, pip-audit and Gitleaks through analysis-mcp;
quality_scan runs Ruff and the LLM review of the riskiest files. Both branches run at the
same time and the fan-in edge hands both results to ``merge``. Executors call the same
agent skills as the LangGraph graph (through an AgentGateway: in-process or A2A), so the
two implementations can be compared on equal terms. Workflows are checkpointed after
every superstep (FileCheckpointStorage) and can resume from a checkpoint.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from agent_framework import Executor, WorkflowBuilder, WorkflowContext, handler

from services.agents.gateway import AgentGateway
from services.scanner_agent.planner import RankedFile, rank_files, source_files

SECURITY_TOOLS = ["run_semgrep", "run_bandit", "run_dependency_audit", "run_secret_scan"]


@dataclass
class ScanRequest:
    scan_id: str
    repo: str
    source: dict | None = None
    files: list[str] | None = None


@dataclass
class Prepared:
    scan_id: str
    repo: str
    sources: list[str]


@dataclass
class BranchResult:
    scan_id: str
    repo: str
    branch: str
    static: list[dict] = field(default_factory=list)
    candidates: list[dict] = field(default_factory=list)
    complete: bool = True
    errors: list[str] = field(default_factory=list)


@dataclass
class ScanOutput:
    scan_id: str
    repo: str
    static: list[dict]
    candidates: list[dict]
    complete: bool
    errors: list[str]


@dataclass
class Validated:
    scan_id: str
    repo: str
    findings: list[dict]
    complete: bool
    errors: list[str]


@dataclass
class GateOutcome:
    scan_id: str
    decision: dict
    findings: list[dict]
    complete: bool
    errors: list[str]
    branches: list[str] = field(default_factory=list)


class ScanExecutor(Executor):
    """Sequential variant: plan (static analysis + ranking) then review every group."""

    def __init__(self, agents: AgentGateway, groups: int = 3):
        super().__init__(id="scan")
        self.agents, self.groups = agents, groups

    @handler
    async def run(self, req: ScanRequest, ctx: WorkflowContext[ScanOutput]) -> None:
        plan, _ = await self.agents.call(
            "scanner-agent",
            "plan_scan",
            {"repo": req.repo, "source": req.source, "files": req.files, "groups": self.groups},
            req.scan_id,
        )
        candidates, complete, errors = [], plan["plan_complete"], list(plan["errors"])
        for group in plan["file_groups"]:
            paths = {g["path"] for g in group}
            result, _ = await self.agents.call(
                "scanner-agent",
                "scan_files",
                {
                    "repo": plan["repo"],
                    "group": group,
                    "static_findings": [
                        f for f in plan["static_findings"] if f["file_path"] in paths
                    ],
                },
                req.scan_id,
            )
            candidates += result["candidate_findings"]
            complete = complete and result["group_report"]["complete"]
            errors += result["group_report"]["errors"]
        await ctx.send_message(
            ScanOutput(
                req.scan_id, plan["repo"], plan["static_findings"], candidates, complete, errors
            )
        )


class PrepareExecutor(Executor):
    """Concurrent variant: get the repository and its source files once."""

    def __init__(self, toolbox_factory: Callable[[], Awaitable]):
        super().__init__(id="prepare")
        self.toolbox_factory = toolbox_factory

    @handler
    async def run(self, req: ScanRequest, ctx: WorkflowContext[Prepared]) -> None:
        tb = await self.toolbox_factory()
        source = req.source or {}
        if source.get("local"):
            info = await tb.import_local_repo(source["local"], req.repo)
        elif source.get("url"):
            info = await tb.clone_repo(source["url"], source.get("ref"), req.repo)
        else:
            info = {"repo_id": req.repo}
        sources = source_files(await tb.list_files(info["repo_id"], "**/*"))
        if req.files is not None:
            sources = [p for p in sources if p in set(req.files)]
        await ctx.send_message(Prepared(req.scan_id, info["repo_id"], sources))


class SecurityScanExecutor(Executor):
    """Security analysers through analysis-mcp (runs in parallel with quality_scan)."""

    def __init__(self, toolbox_factory: Callable[[], Awaitable]):
        super().__init__(id="security_scan")
        self.toolbox_factory = toolbox_factory

    @handler
    async def run(self, prep: Prepared, ctx: WorkflowContext[BranchResult]) -> None:
        tb = await self.toolbox_factory()
        out = BranchResult(prep.scan_id, prep.repo, "security")
        for name in SECURITY_TOOLS:
            try:
                result = await tb.call(name, {"repo": prep.repo})
            except Exception as exc:  # noqa: BLE001 - a failed analyser makes it incomplete
                out.complete = False
                out.errors.append(f"{name}: {str(exc)[:200]}")
                continue
            out.static += result.get("findings", [])
            if result.get("status") != "ok":
                out.complete = False
                out.errors.append(f"{name}: {result.get('status')}")
        await ctx.send_message(out)


class QualityScanExecutor(Executor):
    """Ruff plus LLM review of the riskiest files (runs in parallel with security_scan)."""

    def __init__(
        self, toolbox_factory: Callable[[], Awaitable], agents: AgentGateway, max_files: int = 12
    ):
        super().__init__(id="quality_scan")
        self.toolbox_factory, self.agents, self.max_files = toolbox_factory, agents, max_files

    @handler
    async def run(self, prep: Prepared, ctx: WorkflowContext[BranchResult]) -> None:
        tb = await self.toolbox_factory()
        out = BranchResult(prep.scan_id, prep.repo, "quality")
        try:
            lint = await tb.call("run_linter", {"repo": prep.repo})
            out.static = lint.get("findings", [])
            out.complete = lint.get("status") == "ok"
        except Exception as exc:  # noqa: BLE001
            out.complete = False
            out.errors.append(f"run_linter: {str(exc)[:200]}")
        ranked: list[RankedFile] = rank_files(prep.sources, {}, [])[: self.max_files]
        group = [
            {"path": r.path, "language": r.language, "score": r.score, "reasons": r.reasons}
            for r in ranked
        ]
        if group:
            result, _ = await self.agents.call(
                "scanner-agent",
                "scan_files",
                {"repo": prep.repo, "group": group, "static_findings": out.static},
                prep.scan_id,
            )
            out.candidates = result["candidate_findings"]
            out.complete = out.complete and result["group_report"]["complete"]
            out.errors += result["group_report"]["errors"]
        await ctx.send_message(out)


def _dedupe(static: list[dict]) -> list[dict]:
    """Same issue from several analysers at one line counts once (as run_all_analysers)."""
    from common.models import Finding
    from mcp_servers.analysis_mcp.normalisers import dedupe

    return [f.model_dump(mode="json") for f in dedupe(Finding.model_validate(x) for x in static)]


class MergeExecutor(Executor):
    """Fan-in: receives both branch results together."""

    def __init__(self):
        super().__init__(id="merge")

    @handler
    async def run(self, results: list[BranchResult], ctx: WorkflowContext[ScanOutput]) -> None:
        first = results[0]
        await ctx.send_message(
            ScanOutput(
                first.scan_id,
                first.repo,
                static=_dedupe([f for r in results for f in r.static]),
                candidates=[f for r in results for f in r.candidates],
                complete=all(r.complete for r in results),
                errors=[f"{r.branch}: {e}" for r in results for e in r.errors],
            )
        )
        ctx.set_state("branches", sorted(r.branch for r in results))


class ValidateExecutor(Executor):
    def __init__(self, agents: AgentGateway):
        super().__init__(id="validate")
        self.agents = agents

    @handler
    async def run(self, scan: ScanOutput, ctx: WorkflowContext[Validated]) -> None:
        v, _ = await self.agents.call(
            "validator-agent",
            "validate_findings",
            {
                "repo": scan.repo,
                "static_findings": scan.static,
                "candidate_findings": scan.candidates,
            },
            scan.scan_id,
        )
        await ctx.send_message(
            Validated(
                scan.scan_id,
                scan.repo,
                v["validated"],
                scan.complete and v["complete"],
                scan.errors + v["errors"],
            )
        )


class GateExecutor(Executor):
    def __init__(self, agents: AgentGateway):
        super().__init__(id="gate")
        self.agents = agents

    @handler
    async def run(self, v: Validated, ctx: WorkflowContext[None, GateOutcome]) -> None:
        decision, _ = await self.agents.call(
            "pr-gate-agent",
            "decide_pr",
            {"findings": v.findings, "scan_ok": v.complete, "report_ok": True},
            v.scan_id,
        )
        branches = ctx.get_state("branches") or []
        await ctx.yield_output(
            GateOutcome(v.scan_id, decision, v.findings, v.complete, v.errors, branches)
        )


def sequential_workflow(agents: AgentGateway, *, checkpoint_storage=None, groups: int = 3):
    scan, validate, gate = (
        ScanExecutor(agents, groups),
        ValidateExecutor(agents),
        GateExecutor(agents),
    )
    return (
        WorkflowBuilder(
            name="codeguardian-sequential",
            start_executor=scan,
            checkpoint_storage=checkpoint_storage,
        )
        .add_chain([scan, validate, gate])
        .build()
    )


def concurrent_workflow(
    agents: AgentGateway,
    toolbox_factory: Callable[[], Awaitable],
    *,
    checkpoint_storage=None,
    max_files: int = 12,
):
    prepare = PrepareExecutor(toolbox_factory)
    security = SecurityScanExecutor(toolbox_factory)
    quality = QualityScanExecutor(toolbox_factory, agents, max_files)
    merge, validate, gate = MergeExecutor(), ValidateExecutor(agents), GateExecutor(agents)
    return (
        WorkflowBuilder(
            name="codeguardian-concurrent",
            start_executor=prepare,
            checkpoint_storage=checkpoint_storage,
        )
        .add_fan_out_edges(prepare, [security, quality])
        .add_fan_in_edges([security, quality], merge)
        .add_chain([merge, validate, gate])
        .build()
    )
