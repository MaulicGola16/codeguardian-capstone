"""Phase 9: A2A tokens, agent cards, A2A calls, and the orchestrator over A2A."""

from __future__ import annotations

import asyncio
import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from langgraph.checkpoint.memory import InMemorySaver

from common.a2a_auth import TokenError, issue_token, verify_token
from services.agents.cards import AGENTS
from services.agents.gateway import A2AAgents, AgentCallError
from services.agents.server import create_agent_app
from services.agents.skills import Runtime
from services.memory.store import InMemoryMemory
from services.orchestrator.graph import Deps, build_graph
from services.orchestrator.service import Orchestrator
from services.orchestrator.storage import LocalReportStore
from tests.test_orchestrator import FILES, Model, Toolbox, settings, static_payload

SECRET = "s" * 40


# ---------------------------------------------------------------- tokens


def test_token_round_trip():
    token = issue_token(SECRET, issuer="orchestrator", audience="validator-agent", scan_id="scan-1")
    claims = verify_token(
        token, SECRET, audience="validator-agent", allowed_issuers={"orchestrator"}
    )
    assert claims["scan_id"] == "scan-1" and claims["iss"] == "orchestrator"


@pytest.mark.parametrize(
    ("token_kwargs", "verify_kwargs", "message"),
    [
        ({}, {"secret": "x" * 40}, "bad signature"),
        ({"audience": "report-agent"}, {}, "another agent"),
        ({"issuer": "scanner-agent"}, {}, "may not call"),
        ({"ttl": -100}, {}, "expired"),
    ],
)
def test_token_rejections(token_kwargs, verify_kwargs, message):
    kw = {"issuer": "orchestrator", "audience": "validator-agent", **token_kwargs}
    token = issue_token(SECRET, **kw)
    with pytest.raises(TokenError, match=message):
        verify_token(
            token,
            verify_kwargs.get("secret", SECRET),
            audience="validator-agent",
            allowed_issuers={"orchestrator"},
        )


def test_token_malformed_and_short_secret():
    with pytest.raises(TokenError):
        verify_token("garbage", SECRET, audience="a", allowed_issuers={"orchestrator"})
    with pytest.raises(ValueError):
        issue_token("short", issuer="orchestrator", audience="a")


# ---------------------------------------------------------------- agent apps


def runtime(make_finding, *, critical=True):
    memory = InMemoryMemory()
    payload = static_payload(make_finding, critical=critical)
    model = Model()

    async def factory():
        return Toolbox(FILES, payload)

    return Runtime(
        settings=settings(),
        model_factory=lambda: model,
        memory_factory=lambda: memory,
        toolbox_factory=factory,
    )


def agent_apps(make_finding, **kw):
    rt = runtime(make_finding, **kw)
    return {
        name: create_agent_app(name, rt, public_url=f"http://{name}/", secret=SECRET)
        for name in AGENTS
    }


def test_agent_card_is_public_and_describes_skills(make_finding):
    app = agent_apps(make_finding)["scanner-agent"]
    with TestClient(app) as client:
        card = client.get("/.well-known/agent-card.json").json()
        assert card["name"] == "scanner-agent"
        assert {s["id"] for s in card["skills"]} == {"plan_scan", "scan_files", "scan_diff"}
        assert (
            card["securitySchemes"]["internalBearer"]["httpAuthSecurityScheme"]["scheme"]
            == "bearer"
        )
        assert card["supportedInterfaces"][0]["url"] == "http://scanner-agent/"
        assert client.get("/health").json()["status"] == "ok"


def test_agent_refuses_calls_without_a_valid_token(make_finding):
    app = agent_apps(make_finding)["validator-agent"]
    body = {"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {}}
    with TestClient(app) as client:
        assert client.post("/", json=body).status_code == 401
        wrong_aud = issue_token(SECRET, issuer="orchestrator", audience="report-agent")
        r = client.post("/", json=body, headers={"Authorization": f"Bearer {wrong_aud}"})
        assert r.status_code == 401 and "another agent" in r.json()["error"]
        peer = issue_token(SECRET, issuer="scanner-agent", audience="validator-agent")
        r = client.post("/", json=body, headers={"Authorization": f"Bearer {peer}"})
        assert r.status_code == 401  # only the orchestrator may call agents


def test_agent_without_secret_refuses_everything(make_finding, monkeypatch):
    monkeypatch.delenv("A2A_ALLOW_UNAUTHENTICATED", raising=False)
    app = create_agent_app(
        "report-agent", runtime(make_finding), public_url="http://r/", secret=None
    )
    with TestClient(app) as client:
        assert client.post("/", json={}).status_code == 401
        assert client.get("/.well-known/agent-card.json").status_code == 200


# ---------------------------------------------------------------- A2A calls


def gateway(apps, *, timeout=30, retries=1, override=None):
    transports = {name: httpx.ASGITransport(app=app) for name, app in apps.items()}
    transports.update(override or {})
    return A2AAgents(
        {name: f"http://{name}/" for name in apps},
        SECRET,
        timeout=timeout,
        retries=retries,
        transports=transports,
    )


def test_a2a_call_returns_result_and_hop(make_finding):
    gw = gateway(agent_apps(make_finding))

    async def go():
        try:
            return await gw.call(
                "pr-gate-agent", "decide_pr", {"findings": [], "scan_ok": True}, "scan-42"
            )
        finally:
            await gw.aclose()

    result, hop = asyncio.run(go())
    assert result["decision"] == "approve"
    assert hop.agent == "pr-gate-agent" and hop.task_id and hop.attempts == 1


def test_unknown_skill_is_refused_from_the_card(make_finding):
    gw = gateway(agent_apps(make_finding))
    with pytest.raises(AgentCallError, match="does not offer skill"):
        asyncio.run(gw.call("report-agent", "delete_everything", {}, "scan-1"))


def test_failed_task_is_not_retried(make_finding):
    calls = []
    apps = agent_apps(make_finding)
    inner = httpx.ASGITransport(app=apps["report-agent"])

    class Counting(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            if request.method == "POST":
                calls.append(1)
            return await inner.handle_async_request(request)

    gw = gateway(apps, override={"report-agent": Counting()})
    with pytest.raises(AgentCallError, match="TASK_STATE_FAILED"):
        asyncio.run(gw.call("report-agent", "build_report", {"no": "repo"}, "scan-1"))
    assert len(calls) == 1


class Down(httpx.AsyncBaseTransport):
    def __init__(self):
        self.attempts = 0

    async def handle_async_request(self, request):
        self.attempts += 1
        raise httpx.ConnectError("connection refused")


class Slow(httpx.AsyncBaseTransport):
    def __init__(self):
        self.attempts = 0

    async def handle_async_request(self, request):
        self.attempts += 1
        await asyncio.sleep(5)
        raise AssertionError("should have timed out")


@pytest.mark.parametrize("transport_cls", [Down, Slow])
def test_unreachable_agent_is_retried_once_then_fails(make_finding, transport_cls):
    transport = transport_cls()
    gw = gateway(
        agent_apps(make_finding), timeout=0.3, override={"report-validator-agent": transport}
    )
    started = time.monotonic()
    with pytest.raises(AgentCallError, match="unreachable after 2 attempt"):
        asyncio.run(
            gw.call(
                "report-validator-agent", "validate_report", {"report": {}, "repo": "r"}, "scan-1"
            )
        )
    assert transport.attempts == 2  # first try + one retry (card discovery each time)
    assert time.monotonic() - started < 10


# ---------------------------------------------------------------- orchestrator over A2A


def make_a2a_orch(tmp_path, make_finding, *, override=None, timeout=30, critical=True):
    memory = InMemoryMemory()
    reports = LocalReportStore(tmp_path / "reports")
    gw = gateway(agent_apps(make_finding, critical=critical), timeout=timeout, override=override)
    deps = Deps(agents=gw, memory=memory, reports=reports, settings=settings())
    return Orchestrator(build_graph(deps, InMemorySaver()), deps), reports


def test_full_scan_travels_through_all_agents_over_a2a(tmp_path, make_finding, caplog):
    orch, reports = make_a2a_orch(tmp_path, make_finding)

    async def go():
        scan_id = await orch.start(source={"local": "seeded_repo"}, repo="seeded")
        await orch.wait(scan_id)
        return scan_id, await orch.status(scan_id)

    with caplog.at_level("INFO"):
        scan_id, st = asyncio.run(go())
    assert st["status"] == "completed", st["errors"]
    hops = st["trace"]
    assert {h["via"] for h in hops} == {"a2a"}
    order = [f"{h['agent']}.{h['skill']}" for h in hops]
    assert order[0] == "scanner-agent.plan_scan"
    assert order.count("scanner-agent.scan_files") == 2  # parallel branches
    assert order[-3:] == [
        "validator-agent.validate_findings",
        "report-agent.build_report",
        "report-validator-agent.validate_report",
    ]
    assert all(h["task_id"] for h in hops)
    # every agent-side log line for this run carries the same correlation id
    agent_logs = [r for r in caplog.records if r.getMessage() == "a2a task completed"]
    assert len(agent_logs) == len(hops)
    assert {getattr(r, "scan_id", None) for r in agent_logs} == {scan_id}
    assert reports.load(scan_id)["trace"] == hops


def test_orchestrator_fails_closed_when_an_agent_is_down(tmp_path, make_finding):
    down = Down()
    orch, reports = make_a2a_orch(
        tmp_path, make_finding, timeout=0.5, override={"report-validator-agent": down}
    )

    async def go():
        scan_id = await orch.start(
            source={"local": "seeded_repo"}, repo="seeded", mode="pr", files=["shop/db.py"]
        )
        await orch.wait(scan_id)
        return scan_id, await orch.status(scan_id)

    scan_id, st = asyncio.run(go())
    assert st["status"] == "failed"
    assert down.attempts == 2
    assert any(
        "report-validator-agent.validate_report unreachable after 2" in e for e in st["errors"]
    )
    assert st["decision"]["decision"] == "block"  # decided without the PR gate agent
    assert reports.load(scan_id) is None


def test_payloads_are_exact_json(make_finding):
    """Numbers survive A2A exactly (JSON text parts, not protobuf Value doubles)."""
    gw = gateway(agent_apps(make_finding, critical=False))
    f = static_payload(make_finding, critical=False)["findings"][0]

    async def go():
        try:
            return await gw.call(
                "report-agent",
                "build_report",
                {"repo": "r", "validated": [f], "scan_complete": True},
                "s",
            )
        finally:
            await gw.aclose()

    result, _ = asyncio.run(go())
    line = result["report"]["findings"][0]["start_line"]
    assert line == 8 and isinstance(line, int)
    assert json.dumps(result)  # plain JSON
