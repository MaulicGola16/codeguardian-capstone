"""Phase 8: LangGraph orchestrator routes, fan-out, retries, human review, restart and API."""

from __future__ import annotations

import asyncio
import time

import pytest
from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage

from common.config import Settings
from services.agents.gateway import LocalAgents
from services.agents.skills import Runtime
from services.memory.checkpointer import async_sqlite_checkpointer
from services.memory.store import InMemoryMemory
from services.orchestrator.api import create_app
from services.orchestrator.graph import Deps, build_graph
from services.orchestrator.service import Orchestrator, config_for
from services.orchestrator.storage import LocalReportStore
from services.scanner_agent.planner import RankedFile, group_files
from services.scanner_agent.toolbox import ToolError
from tests.test_scanner_agent import DB_PY
from tests.test_scanner_agent import FakeToolbox as _ScannerToolbox

UTIL_PY = [
    "def total(items):",
    "    t = 0",
    "    for i in items:",
    "        t += i",
    "    return t",
]
SQL_LINE = DB_PY[7]  # cur.execute(f"SELECT * FROM users WHERE name = '{name}'")


class Toolbox(_ScannerToolbox):
    def __init__(self, files, static, fail_import=False):
        super().__init__(files, static)
        self.fail_import = fail_import

    async def import_local_repo(self, source, repo_id):
        if self.fail_import:
            raise ToolError("Source folder not found")
        return {"repo_id": repo_id, "commit": "local", "file_count": len(self.files)}

    async def clone_repo(self, url, ref, repo_id):
        return {"repo_id": repo_id or "cloned"}

    async def file_info(self, repo, path):
        if path not in self.files:
            raise ToolError("File not found")
        return {"path": path, "lines": len(self.files[path])}


class Model:
    """Scanner returns no extra findings; the validator confirms every candidate."""

    def __init__(self):
        self.validator_calls = 0

    def bind_tools(self, tools, tool_choice=None):
        model = self

        class Bound:
            async def ainvoke(self, messages):
                if "validation reviewer" in messages[0].content:
                    model.validator_calls += 1
                    verdicts, current = [], None
                    for ln in messages[1].content.splitlines():
                        if ln.startswith("- id: "):
                            current = {"finding_id": ln.split("id: ")[1]}
                        elif current is not None and ln.strip().startswith("category:"):
                            parts = ln.split()
                            current.update(category=parts[1], severity=parts[3])
                            verdicts.append(
                                {
                                    **current,
                                    "analysis": "a",
                                    "verdict": "confirmed",
                                    "reachable": True,
                                    "mitigated": False,
                                    "confidence": 0.9,
                                    "justification": "j",
                                }
                            )
                            current = None
                    return AIMessage(
                        content="",
                        tool_calls=[
                            {"name": "SubmitVerdicts", "id": "v", "args": {"verdicts": verdicts}}
                        ],
                    )
                return AIMessage(
                    content="",
                    tool_calls=[{"name": "SubmitFindings", "id": "s", "args": {"findings": []}}],
                )

        return Bound()


def static_payload(make_finding, *, critical=True):
    sev = "critical" if critical else "minor"
    cat = "vulnerability" if critical else "code_smell"
    f = make_finding(
        id="SEM-1",
        file_path="shop/db.py",
        start_line=8,
        end_line=8,
        evidence=SQL_LINE,
        source="semgrep",
        rule_id="cg-sql",
        severity=sev,
        category=cat,
        validated=False,
    )
    return {"findings": [f.model_dump(mode="json")], "tools": [], "complete": True}


def settings(**kw) -> Settings:
    base = {
        "scan_groups": 2,
        "report_max_retries": 1,
        "max_llm_files": 10,
        "max_tool_calls": 200,
        "scan_timeout_seconds": 60,
        "llm_concurrency": 2,
    }
    base.update(kw)
    return Settings(_env_file=None, **base)


FILES = {"shop/db.py": DB_PY, "lib/util.py": UTIL_PY, "lib/more.py": UTIL_PY}


def make_orch(
    tmp_path,
    make_finding,
    *,
    checkpointer=None,
    critical=True,
    fail_import=False,
    files=FILES,
    static_complete=True,
    **settings_kw,
):
    memory = InMemoryMemory()
    reports = LocalReportStore(tmp_path / "reports")
    tb_static = static_payload(make_finding, critical=critical)
    if not static_complete:
        tb_static["complete"] = False
        tb_static["tools"] = [{"tool": "bandit", "status": "error"}]

    async def factory():
        return Toolbox(files, tb_static, fail_import=fail_import)

    st = settings(**settings_kw)
    model = Model()
    runtime = Runtime(
        settings=st,
        model_factory=lambda: model,
        memory_factory=lambda: memory,
        toolbox_factory=factory,
    )
    deps = Deps(agents=LocalAgents.shared(runtime), memory=memory, reports=reports, settings=st)
    from langgraph.checkpoint.memory import InMemorySaver

    graph = build_graph(deps, checkpointer or InMemorySaver())
    return Orchestrator(graph, deps), memory, reports


async def run_scan(orch, **kw):
    scan_id = await orch.start(source={"local": "seeded_repo"}, repo="seeded", **kw)
    await orch.wait(scan_id)
    return scan_id, await orch.status(scan_id)


def visited(orch, scan_id):
    async def go():
        hist = [s async for s in orch.graph.aget_state_history(config_for(scan_id))]
        return [n for s in reversed(hist) for n in s.next]

    return asyncio.run(go())


# ---------------------------------------------------------------- full scan


def test_full_scan_publishes_report(tmp_path, make_finding):
    orch, memory, reports = make_orch(tmp_path, make_finding)

    async def go():
        return await run_scan(orch)

    scan_id, st = asyncio.run(go())
    assert st["status"] == "completed", st["errors"]
    assert st["report_status"] == "approved" and st["retry_count"] == 0
    assert st["parallel_groups"] == 2 and st["files_reviewed"] == 3  # fan-out over 2 groups
    report = reports.load(scan_id)
    assert report["summary"]["total"] == 1 and report["findings"][0]["id"] == "SEM-1"
    assert report["changes"] == {"SEM-1": "new"}
    assert "decision" not in report  # full scans have no gate decision
    run = memory.runs("seeded")[0]
    assert run.complete and run.report_id == report["report_id"]
    path = visited(orch, scan_id)
    assert path.index("validate_report") < path.index("publish")
    assert "decide_pr" not in path and "fail" not in path


def test_group_files_balances_by_directory():
    files = [RankedFile(p, "python") for p in ["a/1.py", "a/2.py", "a/3.py", "b/1.py", "c/1.py"]]
    groups = group_files(files, 2)
    assert len(groups) == 2 and sorted(len(g) for g in groups) == [2, 3]
    assert group_files(files[:1], 3) == [[files[0]]]
    assert group_files([], 3) == []


# ---------------------------------------------------------------- report retries


def test_broken_report_loops_back_once_then_fails(tmp_path, make_finding):
    orch, memory, reports = make_orch(tmp_path, make_finding)
    scan_id, st = asyncio.run(run_scan(orch, fault="corrupt_report"))
    assert st["status"] == "failed"
    assert st["retry_count"] == 1
    assert any("report rejected after 1 rebuild" in e for e in st["errors"])
    assert reports.load(scan_id) is None  # nothing published
    path = visited(orch, scan_id)
    assert path.count("build_report") == 2 and path.count("validate_report") == 2
    assert path[-1] == "fail"
    assert memory.runs("seeded")[0].complete is False


def test_report_fixed_on_rebuild_is_published(tmp_path, make_finding):
    orch, _, reports = make_orch(tmp_path, make_finding)
    scan_id, st = asyncio.run(run_scan(orch, fault="corrupt_report_once"))
    assert st["status"] == "completed" and st["retry_count"] == 1
    assert reports.load(scan_id)["summary"]["total"] == 1


# ---------------------------------------------------------------- PR mode and human review


def test_pr_block_pauses_for_review_and_override_approves(tmp_path, make_finding):
    orch, _, reports = make_orch(tmp_path, make_finding)

    async def go():
        scan_id, st = await run_scan(orch, mode="pr", files=["shop/db.py"])
        assert st["status"] == "awaiting_review" and st["next"] == ["human_review"]
        assert st["decision"]["decision"] == "block" and st["decision"]["blocking"] == ["SEM-1"]
        # the block is published first (visible on GitHub), then the run waits for a reviewer
        assert reports.load(scan_id)["decision"]["decision"] == "block"
        ok = await orch.review(
            scan_id,
            {"action": "override", "reviewer": "lead", "reason": "false alarm in test fixture"},
        )
        assert ok
        await orch.wait(scan_id)
        return scan_id, await orch.status(scan_id)

    scan_id, st = asyncio.run(go())
    assert st["status"] == "completed"
    d = reports.load(scan_id)["decision"]
    assert d["decision"] == "approve" and d["check_conclusion"] == "success"
    assert d["override"]["reviewer"] == "lead" and d["override"]["at"]


def test_pr_keep_block(tmp_path, make_finding):
    orch, _, reports = make_orch(tmp_path, make_finding)

    async def go():
        scan_id, _ = await run_scan(orch, mode="pr", files=["shop/db.py"])
        await orch.review(scan_id, {"action": "keep_block", "reviewer": "lead", "reason": "fix it"})
        await orch.wait(scan_id)
        return scan_id

    scan_id = asyncio.run(go())
    d = reports.load(scan_id)["decision"]
    assert d["decision"] == "block" and d["override"] is None


def test_pr_without_blocking_findings_publishes_directly(tmp_path, make_finding):
    orch, _, reports = make_orch(tmp_path, make_finding, critical=False)
    scan_id, st = asyncio.run(run_scan(orch, mode="pr", files=["shop/db.py"]))
    assert st["status"] == "completed"
    assert reports.load(scan_id)["decision"]["decision"] == "approve_with_warnings"
    assert "human_review" not in visited(orch, scan_id)


def test_review_refused_when_not_waiting(tmp_path, make_finding):
    orch, _, _ = make_orch(tmp_path, make_finding)

    async def go():
        scan_id, _ = await run_scan(orch)
        return await orch.review(scan_id, {"action": "override", "reviewer": "x", "reason": "yyy"})

    assert asyncio.run(go()) is False


# ---------------------------------------------------------------- failures


def test_time_budget_fails_closed_with_block_in_pr_mode(tmp_path, make_finding):
    orch, _, reports = make_orch(tmp_path, make_finding)

    real_time = time.time

    async def go():
        scan_id = await orch.start(
            source={"local": "x"}, repo="seeded", mode="pr", files=["shop/db.py"]
        )
        time.time = lambda: real_time() + 3600  # the deadline passes before the first node
        await orch.wait(scan_id)
        return scan_id

    try:
        scan_id = asyncio.run(go())
    finally:
        time.time = real_time
    st = asyncio.run(orch.status(scan_id))
    assert st["status"] == "failed" and st["decision"]["decision"] == "block"
    assert any("time budget" in e for e in st["errors"])
    assert reports.load(scan_id) is None


def test_prepare_failure_routes_to_fail(tmp_path, make_finding):
    orch, _, _ = make_orch(tmp_path, make_finding, fail_import=True)
    _, st = asyncio.run(run_scan(orch))
    assert st["status"] == "failed"
    assert any(e.startswith("prepare_repo:") and "ToolError" in e for e in st["errors"])


def test_incomplete_scan_blocks_pr(tmp_path, make_finding):
    orch, _, reports = make_orch(tmp_path, make_finding, critical=False, static_complete=False)
    scan_id, st = asyncio.run(run_scan(orch, mode="pr", files=["shop/db.py"]))
    d = reports.load(scan_id)["decision"]
    assert d["decision"] == "block" and "did not complete" in d["reasons"][0]
    assert st["scan_complete"] is False


# ---------------------------------------------------------------- persistence


def test_paused_run_survives_restart(tmp_path, make_finding):
    db = tmp_path / "cp.sqlite"

    async def first_process():
        async with async_sqlite_checkpointer(db) as saver:
            orch, _, _ = make_orch(tmp_path, make_finding, checkpointer=saver)
            scan_id, st = await run_scan(orch, mode="pr", files=["shop/db.py"])
            assert st["status"] == "awaiting_review"
            return scan_id

    async def second_process(scan_id):
        async with async_sqlite_checkpointer(db) as saver:
            orch, _, reports = make_orch(tmp_path, make_finding, checkpointer=saver)
            assert (await orch.status(scan_id))["status"] == "awaiting_review"
            assert await orch.resume_unfinished(saver) == []  # waits for a human, not resumed
            await orch.review(
                scan_id,
                {"action": "override", "reviewer": "lead", "reason": "approved after restart"},
            )
            await orch.wait(scan_id)
            return await orch.status(scan_id), reports.load(scan_id)

    scan_id = asyncio.run(first_process())
    st, report = asyncio.run(second_process(scan_id))
    assert st["status"] == "completed" and report["decision"]["override"]["reviewer"] == "lead"


# ---------------------------------------------------------------- API


@pytest.fixture
def api(tmp_path, make_finding, monkeypatch):
    monkeypatch.setenv("ORCHESTRATOR_ALLOW_LOCAL", "1")
    monkeypatch.delenv("ORCHESTRATOR_ALLOW_FAULTS", raising=False)
    orch, _, _ = make_orch(tmp_path, make_finding)
    with TestClient(create_app(orch, token="secret-token")) as client:
        yield client, orch


AUTH = {"Authorization": "Bearer secret-token"}


def test_api_runs_a_scan_to_a_stored_report(api):
    client, orch = api
    r = client.post("/scans", headers=AUTH, json={"local": "seeded_repo", "repo_id": "seeded"})
    assert r.status_code == 202
    scan_id = r.json()["scan_id"]
    for _ in range(200):
        st = client.get(f"/scans/{scan_id}", headers=AUTH).json()
        if st["status"] in {"completed", "failed"}:
            break
        time.sleep(0.02)
    assert st["status"] == "completed"
    report = client.get(f"/scans/{scan_id}/report", headers=AUTH).json()
    assert report["scan_id"] == scan_id and report["summary"]["total"] == 1
    # Phase 14: scope, validation record and settings are stored with the report
    assert {"scope", "validation", "config"} <= report.keys()
    assert report["validation"]["report_validation"]["status"] == "approved"
    page = client.get(f"/scans/{scan_id}/report.html", headers=AUTH)
    assert page.status_code == 200 and page.headers["content-type"].startswith("text/html")
    assert "default-src 'none'" in page.headers["content-security-policy"]
    assert "9. Validation record" in page.text
    assert client.get(f"/scans/{scan_id}/report.html").status_code == 401
    assert client.get("/scans/nope/report.html", headers=AUTH).status_code == 404


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({"local": "x"}, 422),  # repo_id missing
        ({"local": "x", "repo_url": "https://github.com/a/b", "repo_id": "r"}, 422),
        ({"local": "x", "repo_id": "r", "mode": "pr"}, 422),  # PR without files
        ({"local": "x", "repo_id": "../etc"}, 422),
        ({"local": "x", "repo_id": "r", "fault": "corrupt_report"}, 403),  # faults disabled
    ],
)
def test_api_validates_requests(api, body, code):
    client, _ = api
    assert client.post("/scans", headers=AUTH, json=body).status_code == code


def test_api_auth_and_unknown_ids(api):
    client, _ = api
    assert client.post("/scans", json={"local": "x", "repo_id": "r"}).status_code == 401
    assert client.get("/scans/nope", headers=AUTH).status_code == 404
    assert client.get("/scans/..%2Fx", headers=AUTH).status_code == 404
    assert client.get("/scans/nope/report", headers=AUTH).status_code == 404
    review = {"action": "keep_block", "reviewer": "a", "reason": "why not"}
    assert client.post("/scans/nope/review", headers=AUTH, json=review).status_code == 409
    override = {"action": "override", "reviewer": "mallory", "reason": "let me merge"}
    assert client.post("/scans/nope/review", headers=AUTH, json=override).status_code == 403
    assert client.get("/health").status_code == 200


def test_api_refuses_local_sources_by_default(tmp_path, make_finding, monkeypatch):
    monkeypatch.delenv("ORCHESTRATOR_ALLOW_LOCAL", raising=False)
    orch, _, _ = make_orch(tmp_path, make_finding)
    with TestClient(create_app(orch, token="t")) as client:
        r = client.post(
            "/scans",
            headers={"Authorization": "Bearer t"},
            json={"local": "seeded_repo", "repo_id": "seeded"},
        )
    assert r.status_code == 403


# ---------------------------------------------------------------- demo UI (Phase 14)


def _finished_scan(client) -> str:
    r = client.post("/scans", headers=AUTH, json={"local": "seeded_repo", "repo_id": "seeded"})
    scan_id = r.json()["scan_id"]
    for _ in range(200):
        if client.get(f"/scans/{scan_id}", headers=AUTH).json()["status"] in {
            "completed",
            "failed",
        }:
            break
        time.sleep(0.02)
    return scan_id


def test_ui_is_served_with_a_strict_csp(api):
    client, _ = api
    page = client.get("/ui/")
    assert page.status_code == 200 and "CodeGuardian" in page.text
    csp = page.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert client.get("/ui/app.js").headers["content-type"].startswith("text/javascript")
    assert client.get("/ui/app.css").status_code == 200
    assert client.get("/ui/secrets.env").status_code == 404
    assert client.get("/ui/..%2Fapi.py").status_code == 404
    assert client.get("/", follow_redirects=False).headers["location"] == "/ui/"


def test_info_and_scan_list(api):
    client, _ = api
    assert client.get("/info").status_code == 401
    info = client.get("/info", headers=AUTH).json()
    assert info["allow_local"] is True and info["gate_scope"] in {"changed", "all"}
    scan_id = _finished_scan(client)
    assert client.get("/scans").status_code == 401
    scans = client.get("/scans?limit=5", headers=AUTH).json()["scans"]
    assert scans[0]["scan_id"] == scan_id and scans[0]["status"] == "completed"
    assert scans[0]["summary"]["total"] == 1


def test_feedback_from_a_scan_is_recorded_in_memory(api):
    client, _ = api
    scan_id = _finished_scan(client)
    finding_id = client.get(f"/scans/{scan_id}/report", headers=AUTH).json()["findings"][0]["id"]
    body = {"finding_id": finding_id, "decision": "false_positive", "reason": "demo", "user": "me"}
    assert client.post(f"/scans/{scan_id}/feedback", json=body).status_code == 401
    r = client.post(f"/scans/{scan_id}/feedback", headers=AUTH, json=body)
    assert r.status_code == 201 and r.json()["fingerprint"]
    listed = client.get("/memory/feedback?repo=seeded", headers=AUTH).json()["feedback"]
    assert [e["reason"] for e in listed] == ["demo"]
    missing = {**body, "finding_id": "nope"}
    assert client.post(f"/scans/{scan_id}/feedback", headers=AUTH, json=missing).status_code == 404
    bad = {**body, "decision": "delete_everything"}
    assert client.post(f"/scans/{scan_id}/feedback", headers=AUTH, json=bad).status_code == 422


def test_alert_webhook_needs_its_token_and_feeds_the_ui(api, monkeypatch):
    client, _ = api
    payload = {
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": "ServiceDown",
                    "severity": "sev1",
                    "service": "analysis-mcp",
                },
                "annotations": {
                    "summary": "analysis-mcp /health is failing",
                    "runbook": "x#service-down",
                },
                "startsAt": "2026-12-16T10:00:00Z",
            }
        ]
    }
    monkeypatch.delenv("ALERT_WEBHOOK_TOKEN", raising=False)
    assert client.post("/alerts/webhook", json=payload).status_code == 401  # no token configured
    monkeypatch.setenv("ALERT_WEBHOOK_TOKEN", "alert-secret")
    assert client.post("/alerts/webhook", json=payload).status_code == 401
    bad = {"Authorization": "Bearer wrong"}
    assert client.post("/alerts/webhook", headers=bad, json=payload).status_code == 401
    ok = {"Authorization": "Bearer alert-secret"}
    assert client.post("/alerts/webhook", headers=ok, json=payload).json() == {"received": 1}
    assert client.get("/alerts").status_code == 401  # listing needs the API token
    listed = client.get("/alerts", headers=AUTH).json()
    assert [a["alertname"] for a in listed["firing"]] == ["ServiceDown"]
    resolved = {"alerts": [{**payload["alerts"][0], "status": "resolved"}]}
    client.post("/alerts/webhook", headers=ok, json=resolved)
    listed = client.get("/alerts", headers=AUTH).json()
    assert listed["firing"] == [] and len(listed["alerts"]) == 2


def test_ready_reports_dependencies(api):
    client, _ = api
    r = client.get("/ready")
    assert r.status_code in (200, 503) and "checks" in r.json()
