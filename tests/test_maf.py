"""Phase 11: Microsoft Agent Framework workflows and PR gate plan; Foundry validator."""

from __future__ import annotations

import asyncio
import json

import pytest
from agent_framework import InMemoryCheckpointStorage

from services.agents.gateway import LocalAgents
from services.agents.skills import Runtime
from services.foundry import report_validator as fv
from services.maf.pr_gate import gate_plan
from services.maf.workflows import ScanRequest, concurrent_workflow, sequential_workflow
from services.memory.store import InMemoryMemory
from tests.test_orchestrator import FILES, Model, Toolbox, settings, static_payload
from tests.test_validators import FakeToolbox as ReportToolbox
from tests.test_validators import clean_report

SHA = "c" * 40
PR = {"owner": "octo", "repo": "shop", "number": 3, "head_sha": SHA}


class McpLikeToolbox(Toolbox):
    """Adds the generic MCP call() the concurrent workflow uses for single analysers."""

    def __init__(self, files, static, calls):
        super().__init__(files, static)
        self.calls = calls

    async def call(self, name, args):
        self.calls.append(name)
        findings = [
            f
            for f in self.static["findings"]
            if (name == "run_linter") == (f.get("source") == "ruff")
        ]
        return {"findings": findings, "status": "ok", "tool": name}


def runtime(make_finding, calls, *, critical=True):
    payload = static_payload(make_finding, critical=critical)
    memory = InMemoryMemory()
    model = Model()

    async def factory():
        return McpLikeToolbox(FILES, payload, calls)

    rt = Runtime(
        settings=settings(),
        model_factory=lambda: model,
        memory_factory=lambda: memory,
        toolbox_factory=factory,
    )
    return rt, factory


def test_sequential_workflow_scans_validates_and_gates(make_finding):
    rt, _ = runtime(make_finding, [])
    storage = InMemoryCheckpointStorage()
    wf = sequential_workflow(LocalAgents.shared(rt), checkpoint_storage=storage, groups=2)
    result = asyncio.run(wf.run(ScanRequest("s1", "seeded", {"local": "x"})))
    outcome = result.get_outputs()[0]
    assert outcome.decision["decision"] == "block"
    assert [f["id"] for f in outcome.findings] == ["SEM-1"] and outcome.complete
    checkpoints = asyncio.run(storage.list_checkpoints(workflow_name=wf.name))
    assert len(checkpoints) >= 3  # one per superstep: scan, validate, gate


def test_concurrent_workflow_runs_security_and_quality_in_parallel(make_finding):
    calls: list[str] = []
    rt, factory = runtime(make_finding, calls, critical=False)
    wf = concurrent_workflow(LocalAgents.shared(rt), factory)
    result = asyncio.run(wf.run(ScanRequest("s2", "seeded", {"local": "x"})))
    outcome = result.get_outputs()[0]
    assert outcome.branches == ["quality", "security"]  # fan-in received both branches
    assert set(calls) == {
        "run_semgrep",
        "run_bandit",
        "run_dependency_audit",
        "run_secret_scan",
        "run_linter",
    }
    assert outcome.decision["decision"] == "approve_with_warnings"


def test_concurrent_workflow_marks_failed_analyser_incomplete(make_finding):
    calls: list[str] = []
    rt, _ = runtime(make_finding, calls, critical=False)

    class Failing(McpLikeToolbox):
        async def call(self, name, args):
            if name == "run_bandit":
                raise RuntimeError("bandit crashed")
            return await super().call(name, args)

    async def factory():
        return Failing(FILES, static_payload(make_finding, critical=False), calls)

    wf = concurrent_workflow(LocalAgents.shared(rt), factory)
    outcome = asyncio.run(wf.run(ScanRequest("s3", "seeded", {"local": "x"}))).get_outputs()[0]
    assert not outcome.complete
    assert outcome.decision["decision"] == "block"  # fail closed
    assert any("bandit crashed" in e for e in outcome.errors)


# ---------------------------------------------------------------- MAF PR gate plan


def test_gate_plan_block_uses_status_and_request_changes(make_finding):
    f = make_finding(id="SQLI", validated=True).model_dump(mode="json")
    plan = gate_plan(PR, [f], True, "https://cg/r")
    assert plan["decision"] == "block"
    tools = [step["tool"] for step in plan["plan"]]
    assert tools == ["create_commit_status", "submit_review"]
    assert plan["plan"][0]["args"]["state"] == "failure"
    review = plan["plan"][1]["args"]
    assert review["event"] == "REQUEST_CHANGES" and "SQL injection" in review["body"]


def test_gate_plan_with_check_run_and_failed_scan():
    plan = gate_plan({**PR, "check_run_id": 5}, [], False, None)
    assert plan["decision"] == "block" and "did not complete" in plan["reasons"][0]
    assert plan["plan"][0]["tool"] == "update_check_run"
    assert plan["plan"][0]["args"]["conclusion"] == "failure"


# ---------------------------------------------------------------- Foundry report validator


def test_agent_definition_has_checklist_and_optional_mcp_tool():
    d = fv.agent_definition("gpt-4.1-mini")
    assert "Checklist" in d.instructions and not d.tools
    d = fv.agent_definition("gpt-4.1-mini", "https://repo-mcp.example/mcp")
    tool = d.tools[0]
    assert tool.server_label == "repo_mcp" and tool.require_approval == "never"
    assert set(tool.allowed_tools) == {"get_file_hash", "read_file"}


class FakeFoundry(fv.FoundryReportValidator):
    def __init__(self, toolbox, reply=None, error=None):
        super().__init__(toolbox, client=object(), settings=settings())
        self.reply, self.error, self.prompts = reply, error, []

    def _ask_agent(self, prompt):
        self.prompts.append(prompt)
        if self.error:
            raise self.error
        return json.dumps(self.reply)


def test_foundry_validator_merges_mechanical_and_agent_defects():
    report = clean_report()
    report["summary"]["total"] = 9  # mechanical defect
    v = FakeFoundry(
        ReportToolbox(),
        reply={
            "approved": False,
            "defects": [
                {
                    "check": "fix_inappropriate",
                    "level": "error",
                    "finding_id": "F2",
                    "message": "fix does not apply",
                },
                {
                    "check": "summary_mismatch",
                    "level": "error",
                    "finding_id": None,
                    "message": "duplicate of the mechanical defect",
                },
            ],
        },
    )
    verdict = asyncio.run(v.validate(report, "r"))
    checks = [(d["check"], d["source"]) for d in verdict["defects"]]
    assert ("summary_mismatch", "mechanical") in checks
    assert ("fix_inappropriate", "llm") in checks
    assert checks.count(("summary_mismatch", "llm")) == 0  # not repeated
    assert not verdict["approved"] and verdict["validated_by"] == "foundry:report-validator"
    assert "Mechanical check results" in v.prompts[0]


def test_foundry_validator_approves_clean_report():
    v = FakeFoundry(
        ReportToolbox(),
        reply={
            "approved": True,
            "defects": [
                {"check": "wording_unclear", "level": "warning", "finding_id": "F1", "message": "x"}
            ],
        },
    )
    assert asyncio.run(v.validate(clean_report(), "r"))["approved"]


def test_foundry_validator_fails_closed_when_agent_unreachable():
    v = FakeFoundry(ReportToolbox(), error=PermissionError("no Azure AI User role"))
    verdict = asyncio.run(v.validate(clean_report(), "r"))
    assert not verdict["approved"]
    assert verdict["defects"][-1]["check"] == "judgement_unavailable"


@pytest.mark.parametrize("backend", ["foundry"])
def test_validate_report_skill_uses_foundry_backend(monkeypatch, backend):
    from services.agents import skills

    seen = {}

    class Stub:
        def __init__(self, toolbox, settings=None):
            seen["toolbox"] = toolbox

        async def validate(self, report, repo):
            seen["repo"] = repo
            return {"approved": True, "defects": [], "validated_by": "foundry:report-validator"}

    monkeypatch.setattr(fv, "FoundryReportValidator", Stub)
    st = settings(report_validator_backend=backend)

    async def factory():
        return ReportToolbox()

    out = asyncio.run(
        skills.validate_report(
            {"report": clean_report(), "repo": "r"}, Runtime(settings=st, toolbox_factory=factory)
        )
    )
    assert out["validated_by"] == "foundry:report-validator" and seen["repo"] == "r"


def test_called_tools_counts_only_successful_calls():
    from types import SimpleNamespace as NS

    from services.maf.pr_gate import called_tools

    def call(cid, name):
        return NS(type="function_call", call_id=cid, name=name)

    def result(cid, exception=None, value="ok"):
        return NS(type="function_result", call_id=cid, exception=exception, result=value)

    response = NS(
        messages=[
            NS(contents=[call("1", "apply_gate_policy")]),
            NS(contents=[result("1")]),
            NS(contents=[call("2", "submit_review"), call("3", "create_commit_status")]),
            NS(
                contents=[
                    result("2", exception="bad arguments"),
                    result("3", value="Error: Argument parsing failed."),
                ]
            ),
        ]
    )
    assert called_tools(response) == ["apply_gate_policy"]  # failed publishes do not count
