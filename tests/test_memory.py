"""Phase 7: memory stores, new/existing/fixed tagging, feedback API, pipeline, checkpointer."""

from __future__ import annotations

import asyncio
from typing import TypedDict

import pytest
from fastapi.testclient import TestClient

from common.models import Finding
from common.report import build_report
from services.code_validator_agent.memory import FeedbackEntry
from services.feedback_api.app import create_app
from services.memory.checkpointer import sqlite_checkpointer
from services.memory.history import record_scan
from services.memory.models import ChangeTag, FindingStatus, RunRecord
from services.memory.store import CosmosMemory, InMemoryMemory
from services.report_validator_agent.checks import check_structure, check_summary


def make(id_: str, line: int, evidence: str, path: str = "app/db.py", **kw) -> Finding:
    data = {
        "id": id_,
        "category": "vulnerability",
        "severity": "critical",
        "title": f"Issue {id_}",
        "file_path": path,
        "start_line": line,
        "end_line": line,
        "evidence": evidence,
        "explanation": "e",
        "suggested_fix": "f",
        "rule_id": f"rule-{id_}",
        "validated": True,
    }
    data.update(kw)
    return Finding.model_validate(data)


A = make("A", 10, "cursor.execute(q % name)")
B = make("B", 20, "os.system(cmd)")
C = make("C", 5, "import json", path="app/settings.py", category="code_smell", severity="info")


# ---------------------------------------------------------------- history


def test_first_scan_is_all_new():
    mem = InMemoryMemory()
    changes = record_scan(mem, "r", "run1", [A, B], complete=True)
    assert changes.tags == {"A": ChangeTag.NEW, "B": ChangeTag.NEW}
    assert changes.fixed == []
    assert {r.id for r in mem.findings("r")} == {A.fingerprint(), B.fingerprint()}


def test_second_scan_tags_existing_new_and_fixed():
    mem = InMemoryMemory()
    record_scan(mem, "r", "run1", [A, B], complete=True)
    moved_a = A.model_copy(update={"start_line": 14, "end_line": 14, "id": "A2"})  # code moved
    changes = record_scan(mem, "r", "run2", [moved_a, C], complete=True)
    assert changes.tags == {"A2": ChangeTag.EXISTING, "C": ChangeTag.NEW}
    assert [r.finding.id for r in changes.fixed] == ["B"]
    rec_a = next(r for r in mem.findings("r") if r.fingerprint == A.fingerprint())
    assert (
        rec_a.times_seen == 2 and rec_a.first_seen_run == "run1" and rec_a.last_seen_run == "run2"
    )
    assert rec_a.finding.start_line == 14  # latest location kept
    rec_b = next(r for r in mem.findings("r") if r.fingerprint == B.fingerprint())
    assert rec_b.status is FindingStatus.FIXED and rec_b.fixed_run == "run2"


def test_fixed_finding_that_returns_is_new_again():
    mem = InMemoryMemory()
    record_scan(mem, "r", "run1", [A], complete=True)
    record_scan(mem, "r", "run2", [], complete=True)
    changes = record_scan(mem, "r", "run3", [A], complete=True)
    assert changes.tags == {"A": ChangeTag.NEW}  # regression shows up as new
    assert mem.findings("r", FindingStatus.OPEN)[0].fixed_run is None


def test_incomplete_scan_never_marks_fixed():
    mem = InMemoryMemory()
    record_scan(mem, "r", "run1", [A, B], complete=True)
    changes = record_scan(mem, "r", "run2", [A], complete=False)
    assert changes.fixed == []
    assert len(mem.findings("r", FindingStatus.OPEN)) == 2


def test_diff_scan_only_fixes_findings_in_scanned_files():
    mem = InMemoryMemory()
    record_scan(mem, "r", "run1", [A, C], complete=True)
    changes = record_scan(mem, "r", "run2", [], complete=True, scanned_files={"app/db.py"})
    assert [r.finding.id for r in changes.fixed] == ["A"]  # C's file was not scanned


def test_suppressed_findings_stay_open_and_untagged():
    mem = InMemoryMemory()
    record_scan(mem, "r", "run1", [A, C], complete=True)
    changes = record_scan(mem, "r", "run2", [A], suppressed=[C], complete=True)
    assert changes.tags == {"A": ChangeTag.EXISTING}
    assert changes.fixed == []
    assert len(mem.findings("r", FindingStatus.OPEN)) == 2


def test_duplicate_fingerprints_get_the_same_tag():
    mem = InMemoryMemory()
    record_scan(mem, "r", "run1", [A], complete=True)
    twin = A.model_copy(update={"id": "A-twin"})
    changes = record_scan(mem, "r", "run2", [A, twin], complete=True)
    assert changes.tags == {"A": ChangeTag.EXISTING, "A-twin": ChangeTag.EXISTING}


def test_repositories_are_isolated():
    mem = InMemoryMemory()
    record_scan(mem, "r1", "run1", [A], complete=True)
    changes = record_scan(mem, "r2", "run1", [A], complete=True)
    assert changes.tags == {"A": ChangeTag.NEW}


# ---------------------------------------------------------------- report with changes


def test_report_carries_change_tags_and_passes_checks():
    mem = InMemoryMemory()
    record_scan(mem, "r", "run1", [A, B], complete=True)
    changes = record_scan(mem, "r", "run2", [A, C], suppressed=[], complete=True)
    report = build_report(
        "r",
        [A, C],
        changes={k: v.value for k, v in changes.tags.items()},
        fixed=[x.finding for x in changes.fixed],
        suppressed=[],
    )
    s = report.summary
    assert (s.new, s.existing, s.fixed) == (1, 1, 1)
    raw = report.model_dump(mode="json")
    defects, parsed = check_structure(raw)
    assert [d for d in defects if d.level == "error"] == []
    assert check_summary(raw, parsed) == []
    raw["summary"]["existing"] = 2
    raw["changes"]["ghost"] = "new"
    found = {d.check for d in check_summary(raw, parsed)}
    assert {"summary_mismatch", "change_tag_unknown_id"} <= found


# ---------------------------------------------------------------- Cosmos store


class FakeContainer:
    def __init__(self):
        self.items: dict[tuple[str, str], dict] = {}

    def create_item(self, body):
        from azure.cosmos.exceptions import CosmosResourceExistsError

        key = (body["repo"], body["id"])
        if key in self.items:
            raise CosmosResourceExistsError(message="exists")
        self.items[key] = body

    def upsert_item(self, body):
        self.items[(body["repo"], body["id"])] = {**body, "_etag": "x", "_ts": 1}

    def query_items(self, query, parameters, partition_key):
        params = {p["name"]: p["value"] for p in parameters}
        assert params["@repo"] == partition_key  # always single-partition queries
        rows = [v for (repo, _), v in self.items.items() if repo == partition_key]
        if "@status" in params:
            rows = [r for r in rows if r["status"] == params["@status"]]
        return rows


class FakeDatabase:
    def __init__(self):
        self.containers = {}

    def create_container_if_not_exists(self, id, partition_key):
        assert partition_key["paths"] == ["/repo"]
        return self.containers.setdefault(id, FakeContainer())


class FakeCosmosClient:
    def __init__(self):
        self.db = FakeDatabase()

    def create_database_if_not_exists(self, name):
        assert name == "codeguardian"
        return self.db


def test_cosmos_memory_round_trip():
    client = FakeCosmosClient()
    mem = CosmosMemory(client=client)
    assert set(client.db.containers) == {"findings", "feedback", "runs", "deliveries"}
    assert mem.seen_delivery("r", "delivery-1") is False
    assert mem.seen_delivery("r", "delivery-1") is True  # duplicate webhook delivery
    record_scan(mem, "r", "run1", [A, B], complete=True)
    record_scan(mem, "r", "run2", [A], complete=True)
    assert {r.status for r in mem.findings("r")} == {FindingStatus.OPEN, FindingStatus.FIXED}
    assert len(mem.findings("r", FindingStatus.OPEN)) == 1
    mem.add_feedback(
        FeedbackEntry(
            repo="r", decision="false_positive", fingerprint="f" * 32, reason="x", user="dev"
        )
    )
    assert [e.user for e in mem.entries("r")] == ["dev"]
    mem.save_run(RunRecord(id="run1", repo="r", started_at="2026-01-01T00:00:00+00:00"))
    assert [r.id for r in mem.runs("r")] == ["run1"]
    assert mem.entries("other") == []


# ---------------------------------------------------------------- feedback API


@pytest.fixture
def api():
    mem = InMemoryMemory()
    record_scan(mem, "org/shop", "run1", [A, C], complete=True)
    return TestClient(create_app(mem, token="t0ken")), mem


AUTH = {"Authorization": "Bearer t0ken"}


def test_feedback_by_finding_id(api):
    client, mem = api
    r = client.post(
        "/feedback",
        headers=AUTH,
        json={
            "repo": "org/shop",
            "decision": "false_positive",
            "finding_id": "C",
            "user": "dev@example.com",
            "reason": "used by a plugin",
        },
    )
    assert r.status_code == 201
    body = r.json()
    assert body["fingerprint"] == C.fingerprint() and body["user"] == "dev@example.com"
    assert body["created_at"]
    assert [e.fingerprint for e in mem.entries("org/shop")] == [C.fingerprint()]
    listed = client.get("/feedback", params={"repo": "org/shop"}, headers=AUTH).json()
    assert listed[0]["decision"] == "false_positive"


def test_feedback_by_rule_and_path(api):
    client, mem = api
    r = client.post(
        "/feedback",
        headers=AUTH,
        json={
            "repo": "org/shop",
            "decision": "accepted_risk",
            "rule_id": "B101",
            "path_pattern": "tests/*",
            "user": "lead",
            "reason": "asserts are fine in tests",
        },
    )
    assert r.status_code == 201 and r.json()["path_pattern"] == "tests/*"


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({"decision": "false_positive", "finding_id": "C", "user": "u"}, 422),  # no reason
        ({"decision": "false_positive", "finding_id": "nope", "user": "u", "reason": "x"}, 404),
        ({"decision": "fixed", "finding_id": "C", "fingerprint": "a" * 32, "user": "u"}, 422),
        ({"decision": "accepted_risk", "rule_id": "B1", "user": "u", "reason": "x"}, 422),
        ({"decision": "maybe", "finding_id": "C", "user": "u", "reason": "x"}, 422),
        ({"decision": "fixed", "finding_id": "C", "user": ""}, 422),
    ],
)
def test_feedback_validation(api, body, code):
    client, _ = api
    assert (
        client.post("/feedback", headers=AUTH, json={"repo": "org/shop", **body}).status_code
        == code
    )


def test_feedback_api_requires_token(api):
    client, _ = api
    assert client.get("/feedback", params={"repo": "org/shop"}).status_code == 401
    bad = {"Authorization": "Bearer wrong"}
    assert client.get("/feedback", params={"repo": "org/shop"}, headers=bad).status_code == 401
    assert client.get("/health").status_code == 200


def test_findings_and_runs_endpoints(api):
    client, mem = api
    mem.save_run(RunRecord(id="run1", repo="org/shop", started_at="2026-01-01T00:00:00+00:00"))
    open_ = client.get("/findings", params={"repo": "org/shop", "status": "open"}, headers=AUTH)
    assert {f["finding"]["id"] for f in open_.json()} == {"A", "C"}
    assert client.get("/runs", params={"repo": "org/shop"}, headers=AUTH).json()[0]["id"] == "run1"
    assert client.get("/findings", params={"repo": "../x"}, headers=AUTH).status_code == 422


# ---------------------------------------------------------------- checkpointer


class State(TypedDict):
    steps: list[str]


def test_checkpointer_resumes_after_restart(tmp_path):
    from langgraph.graph import END, START, StateGraph

    calls = {"scan": 0, "report": 0}
    crash = {"on": True}

    def scan(state: State) -> State:
        calls["scan"] += 1
        return {"steps": [*state["steps"], "scan"]}

    def report(state: State) -> State:
        calls["report"] += 1
        if crash["on"]:
            raise RuntimeError("process killed")
        return {"steps": [*state["steps"], "report"]}

    def build(saver):
        g = StateGraph(State)
        g.add_node("scan", scan)
        g.add_node("report", report)
        g.add_edge(START, "scan")
        g.add_edge("scan", "report")
        g.add_edge("report", END)
        return g.compile(checkpointer=saver)

    db = tmp_path / "cp.sqlite"
    config = {"configurable": {"thread_id": "scan-123"}}
    with sqlite_checkpointer(db) as saver, pytest.raises(RuntimeError):
        build(saver).invoke({"steps": []}, config)

    crash["on"] = False
    with sqlite_checkpointer(db) as saver:  # a new process: new saver, same file
        graph = build(saver)
        assert graph.get_state(config).values["steps"] == ["scan"]
        final = graph.invoke(None, config)  # resume, do not restart
    assert final["steps"] == ["scan", "report"]
    assert calls == {"scan": 1, "report": 2}


def test_pipeline_end_to_end_with_memory():
    """Scanner, validator, memory and report together, with fakes for LLM and MCP."""
    from langchain_core.messages import AIMessage

    from services.scan_pipeline.pipeline import run_pipeline
    from tests.test_scanner_agent import DB_PY, FakeToolbox

    def script(messages):
        system = messages[0].content
        if "validation reviewer" in system:
            ids = [
                line.split("id: ")[1]
                for line in messages[1].content.splitlines()
                if line.startswith("- id: ")
            ]
            return AIMessage(
                content="",
                tool_calls=[
                    {
                        "name": "SubmitVerdicts",
                        "id": "v",
                        "args": {
                            "verdicts": [
                                {
                                    "finding_id": i,
                                    "analysis": "a",
                                    "verdict": "confirmed",
                                    "reachable": True,
                                    "mitigated": False,
                                    "category": "vulnerability",
                                    "severity": "critical",
                                    "confidence": 0.9,
                                    "justification": "j",
                                }
                                for i in ids
                            ]
                        },
                    }
                ],
            )
        return AIMessage(
            content="", tool_calls=[{"name": "SubmitFindings", "id": "s", "args": {"findings": []}}]
        )

    class Model:
        def bind_tools(self, tools, tool_choice=None):
            class Bound:
                async def ainvoke(self, messages):
                    return script(messages)

            return Bound()

    static = make(
        "SEM-1", 8, DB_PY[7], path="shop/db.py", source="semgrep", rule_id="cg-sql", validated=False
    )
    mem = InMemoryMemory()

    async def once():
        toolbox = FakeToolbox(
            {"shop/db.py": DB_PY},
            {"findings": [static.model_dump(mode="json")], "tools": [], "complete": True},
        )
        toolbox.file_info = _file_info(toolbox)
        return await run_pipeline("seeded", toolbox=toolbox, model=Model(), memory=mem)

    first = asyncio.run(once())
    assert first.complete and first.report.changes == {"SEM-1": "new"}
    assert first.report_verdict.approved
    mem.add_feedback(
        FeedbackEntry(
            repo="seeded",
            decision="false_positive",
            fingerprint=static.fingerprint(),
            reason="test",
            user="dev",
        )
    )
    second = asyncio.run(once())
    assert second.report.findings == []
    assert [f.id for f in second.report.suppressed] == ["SEM-1"]
    assert second.report.summary.suppressed == 1 and second.report.summary.fixed == 0
    runs = mem.runs("seeded")
    assert {r.id for r in runs} == {first.run_id, second.run_id}
    assert all(r.complete and r.finished_at for r in runs)
    assert next(r for r in runs if r.id == second.run_id).suppressed == 1


def _file_info(toolbox):
    async def file_info(repo, path):
        return {"path": path, "lines": len(toolbox.files[path])}

    return file_info
