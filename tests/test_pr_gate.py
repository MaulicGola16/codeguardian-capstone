"""Phase 10: webhook intake, GitHub publishing, App auth, neighbours, PR gate end to end."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from langgraph.checkpoint.memory import InMemorySaver

from mcp_servers.github_mcp.client import GitHubClient, GitHubError
from services.agents.gateway import LocalAgents
from services.agents.skills import Runtime, plan_scan
from services.code_validator_agent.memory import FeedbackEntry
from services.memory.store import InMemoryMemory
from services.orchestrator.api import create_app
from services.orchestrator.graph import Deps, build_graph
from services.orchestrator.service import Orchestrator
from services.orchestrator.storage import LocalReportStore
from services.orchestrator.webhook import scan_id_for, verify_signature
from services.pr_gate_agent import publisher
from services.scanner_agent.planner import changed_functions
from tests.test_orchestrator import FILES, Model, Toolbox, settings, static_payload

SHA = "a" * 40
SECRET = "webhook-secret-for-tests"


class FakeGitHub:
    def __init__(self, mode="app", fail_on=None):
        self.mode = mode
        self.calls: list[tuple[str, dict]] = []
        self.fail_on = fail_on or set()

    async def call(self, tool, args):
        self.calls.append((tool, args))
        if tool in self.fail_on:
            raise RuntimeError(f"{tool} failed")
        if tool == "get_auth_mode":
            return {"mode": self.mode}
        if tool == "create_check_run":
            return {"id": 777, "status": "in_progress"}
        if tool == "get_pr_files":
            return [
                {"filename": "shop/db.py", "status": "modified"},
                {"filename": "old.py", "status": "removed"},
            ]
        if tool == "get_pr_diff":
            return "+++ b/shop/db.py\n@@ -1 +1 @@ def find(name):\n-x\n+y\n"
        return {"ok": True, "tool": tool, "event": args.get("event")}

    def tools(self):
        return [c[0] for c in self.calls]

    def last(self, tool):
        return next(a for t, a in reversed(self.calls) if t == tool)


PR = {
    "owner": "octo",
    "repo": "shop",
    "number": 7,
    "head_sha": SHA,
    "head_ref": "feat",
    "full_name": "octo/shop",
    "clone_url": "https://github.com/octo/shop.git",
}


def finding_dict(make_finding, **kw):
    return make_finding(**kw).model_dump(mode="json")


# ---------------------------------------------------------------- publisher


def test_start_check_app_and_token_modes():
    app_gh, token_gh = FakeGitHub("app"), FakeGitHub("token")
    pr = asyncio.run(publisher.start_check(app_gh, PR, "https://cg/scans/x/report"))
    assert pr["check_run_id"] == 777 and pr["github_mode"] == "app"
    pr = asyncio.run(publisher.start_check(token_gh, PR))
    assert "check_run_id" not in pr
    assert token_gh.last("create_commit_status")["state"] == "pending"


def test_publish_block_with_annotations(make_finding):
    gh = FakeGitHub()
    blocker = finding_dict(
        make_finding, id="SQLI", file_path="shop/db.py", start_line=8, end_line=8
    )
    smell = finding_dict(
        make_finding,
        id="SMELL",
        category="code_smell",
        severity="info",
        cwe=None,
        start_line=3,
        end_line=3,
    )
    decision = {"decision": "block", "reasons": ["1 blocking finding(s)"], "blocking": ["SQLI"]}
    pr = {**PR, "check_run_id": 777}
    asyncio.run(
        publisher.publish_decision(gh, pr, decision, [blocker, smell], "https://cg/scans/x/report")
    )
    check = gh.last("update_check_run")
    assert check["conclusion"] == "failure" and check["check_run_id"] == 777
    levels = {a["start_line"]: a["annotation_level"] for a in check["annotations"]}
    assert levels == {8: "failure", 3: "notice"}
    review = gh.last("submit_review")
    assert review["event"] == "REQUEST_CHANGES" and review["commit_id"] == SHA
    assert (
        "1 critical" in review["body"]
        and "[Full report](https://cg/scans/x/report)" in review["body"]
    )
    assert "**Blocking findings**" in review["body"]


def test_publish_approve_in_token_mode(make_finding):
    gh = FakeGitHub("token")
    decision = {"decision": "approve", "reasons": ["No findings."], "blocking": []}
    asyncio.run(publisher.publish_decision(gh, PR, decision, [], None))
    assert gh.last("create_commit_status")["state"] == "success"
    assert "update_check_run" not in gh.tools()
    assert gh.last("submit_review")["event"] == "APPROVE"


def test_publish_failure_and_override_text(make_finding):
    gh = FakeGitHub()
    asyncio.run(publisher.publish_failure(gh, {**PR, "check_run_id": 1}, "scanner timed out"))
    assert gh.last("update_check_run")["conclusion"] == "failure"
    assert "re-run" in gh.last("submit_review")["body"]
    decision = {
        "decision": "approve",
        "reasons": [],
        "blocking": [],
        "override": {"reviewer": "lead", "reason": "accepted risk", "at": "t"},
    }
    text = publisher.summary_markdown(decision, [], None)
    assert "Override by **lead**" in text and "accepted risk" in text


# ---------------------------------------------------------------- GitHub client


def _client(handler):
    return GitHubClient(read_token="r", write_token="w", transport=httpx.MockTransport(handler))


def test_own_pr_review_falls_back_to_comment():
    events = []

    def handler(request):
        body = json.loads(request.content)
        events.append(body["event"])
        if body["event"] != "COMMENT":
            return httpx.Response(
                422,
                json={
                    "message": "Unprocessable Entity",
                    "errors": ["Can not approve your own pull request"],
                },
            )
        return httpx.Response(200, json={"id": 1, "state": "COMMENTED"})

    result = _client(handler).submit_review("octo", "shop", 7, "APPROVE", "ok")
    assert events == ["APPROVE", "COMMENT"] and result["event"] == "COMMENT"


def test_other_review_errors_are_not_hidden():
    def handler(request):
        return httpx.Response(422, json={"message": "Validation Failed"})

    with pytest.raises(GitHubError):
        _client(handler).submit_review("octo", "shop", 7, "APPROVE", "ok")


def test_commit_status():
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["body"] = json.loads(request.content)
        return httpx.Response(201, json={"id": 5, "state": "failure", "context": "CodeGuardian AI"})

    c = _client(handler)
    c.create_commit_status("octo", "shop", SHA, "failure", "block: 1 critical", "https://cg/report")
    assert seen["url"].endswith(f"/repos/octo/shop/statuses/{SHA}")
    assert seen["body"]["context"] == "CodeGuardian AI"
    with pytest.raises(GitHubError):
        c.create_commit_status("octo", "shop", "abc", "failure", "x")
    with pytest.raises(GitHubError):
        c.create_commit_status("octo", "shop", SHA, "maybe", "x")


def test_github_app_installation_token(monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    monkeypatch.setenv("GITHUB_APP_ID", "12345")
    monkeypatch.setenv("GITHUB_PRIVATE_KEY", pem)
    seen = []

    def handler(request):
        seen.append((request.method, request.url.path, request.headers["Authorization"][:12]))
        if request.url.path == "/repos/octo/shop/installation":
            return httpx.Response(200, json={"id": 99})
        if request.url.path == "/app/installations/99/access_tokens":
            return httpx.Response(201, json={"token": "ghs_installation", "expires_at": "x"})
        assert request.headers["Authorization"] == "Bearer ghs_installation"
        return httpx.Response(201, json={"id": 1, "status": "in_progress"})

    c = GitHubClient(transport=httpx.MockTransport(handler))
    assert c.auth_mode == "app"
    c.create_check_run("octo", "shop", SHA)
    c.create_check_run("octo", "shop", SHA)  # token cached
    paths = [p for _, p, _ in seen]
    assert paths.count("/app/installations/99/access_tokens") == 1
    assert seen[0][2].startswith("Bearer ey")  # app JWT


# ---------------------------------------------------------------- planning for PRs


def test_changed_functions():
    diff = (
        "+++ b/shop/db.py\n@@ -10,3 +10,4 @@ def get_user(name):\n-    q = 1\n+    q = 2\n"
        "+def helper(x):\n+++ b/README.md\n@@ -1 +1 @@\n-def nope():\n"
    )
    assert changed_functions(diff) == {"shop/db.py": {"get_user", "helper"}}


class MovedBranchToolbox(Toolbox):
    async def import_local_repo(self, source, repo_id):
        return {"repo_id": repo_id, "commit": "b" * 40}  # not the PR head commit


def _runtime(make_finding, files):
    async def factory():
        return MovedBranchToolbox(files, static_payload(make_finding))

    return Runtime(settings=settings(), model_factory=Model, toolbox_factory=factory)


def test_plan_scan_adds_neighbours_and_checks_commit(make_finding):
    files = {
        **FILES,
        "shop/api.py": ["from shop.db import find", "def view(n):", "    return find(n)"],
    }
    rt = _runtime(make_finding, files)
    plan = asyncio.run(
        plan_scan(
            {
                "repo": "r",
                "source": {"local": "x"},
                "files": ["shop/db.py"],
                "diff": "+++ b/shop/db.py\n@@ -8 +8 @@ def find(name):\n-a\n+b\n",
                "expected_commit": SHA,
            },
            rt,
        )
    )
    assert plan["neighbours"] == ["shop/api.py"]
    assert plan["scanned_files"] == ["shop/db.py", "shop/api.py"]
    assert plan["plan_complete"] is False and "branch moved" in plan["errors"][-1]


# ---------------------------------------------------------------- webhook


def sign(body: bytes) -> str:
    return "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


def pr_event(action="opened", draft=False, sha=SHA):
    return {
        "action": action,
        "repository": {"full_name": "octo/shop", "clone_url": "https://github.com/octo/shop.git"},
        "pull_request": {
            "number": 7,
            "draft": draft,
            "html_url": "https://github.com/x",
            "head": {
                "sha": sha,
                "ref": "feat",
                "repo": {"clone_url": "https://github.com/octo/shop.git"},
            },
        },
    }


class RecordingOrch:
    def __init__(self, s, memory=None):
        self.started = []
        self.deps = type(
            "D",
            (),
            {
                "memory": memory or InMemoryMemory(),
                "settings": s,
                "github": FakeGitHub(),
                "report_url": staticmethod(lambda sid: f"https://cg/{sid}"),
            },
        )()

    async def exists(self, scan_id):
        return any(k["scan_id"] == scan_id for k in self.started)

    async def start(self, **kw):
        self.started.append(kw)
        return kw["scan_id"]


@pytest.fixture
def hook():
    s = settings()
    s.webhook_secret = SECRET  # pydantic coerces on validation only; keep simple below
    from pydantic import SecretStr

    s.webhook_secret = SecretStr(SECRET)
    orch = RecordingOrch(s)
    with TestClient(create_app(orch, token="t")) as client:
        yield client, orch


def post(client, payload, event="pull_request", delivery="d1", signature=None):
    body = json.dumps(payload).encode()
    headers = {
        "X-GitHub-Event": event,
        "X-GitHub-Delivery": delivery,
        "X-Hub-Signature-256": signature or sign(body),
        "Content-Type": "application/json",
    }
    return client.post("/webhooks/github", content=body, headers=headers)


def test_signature_check():
    assert verify_signature("k", b"x", "sha256=" + hmac.new(b"k", b"x", hashlib.sha256).hexdigest())
    assert not verify_signature("k", b"x", "sha256=00")
    assert not verify_signature("k", b"x", None)


def test_webhook_rejects_bad_signature_before_anything(hook):
    client, orch = hook
    r = post(client, pr_event(), signature="sha256=" + "0" * 64)
    assert r.status_code == 401 and orch.started == []


def test_webhook_refuses_everything_without_a_secret():
    orch = RecordingOrch(settings())
    with TestClient(create_app(orch, token="t")) as client:
        assert post(client, pr_event()).status_code == 503


@pytest.mark.parametrize(
    ("payload", "event", "status"),
    [
        (pr_event("closed"), "pull_request", "ignored"),
        (pr_event("opened"), "issues", "ignored"),
        (pr_event(draft=True), "pull_request", "ignored"),
        ({"zen": "hi"}, "ping", "pong"),
    ],
)
def test_webhook_ignores_other_events(hook, payload, event, status):
    client, orch = hook
    r = post(client, payload, event=event)
    assert r.json()["status"] == status and orch.started == []


def test_webhook_accepts_pr_and_starts_scan(hook):
    client, orch = hook
    r = post(client, pr_event("synchronize"))
    assert r.status_code == 202 and r.json()["status"] == "accepted"
    for _ in range(100):
        if orch.started:
            break
        time.sleep(0.02)
    kw = orch.started[0]
    assert kw["mode"] == "pr" and kw["files"] == ["shop/db.py"]  # removed files skipped
    assert kw["source"] == {"url": "https://github.com/octo/shop.git", "ref": "feat"}
    assert kw["memory_repo"] == "octo/shop" and kw["pr"]["check_run_id"] == 777
    assert kw["scan_id"] == scan_id_for("octo", "shop", 7, SHA)
    assert "def find" in kw["diff"]
    assert orch.deps.github.tools()[:2] == ["get_auth_mode", "create_check_run"]


def test_webhook_deduplicates_deliveries_and_commits(hook):
    client, orch = hook
    assert post(client, pr_event(), delivery="same").json()["status"] == "accepted"
    assert post(client, pr_event(), delivery="same").json()["status"] == "duplicate"
    for _ in range(100):
        if orch.started:
            break
        time.sleep(0.02)
    assert post(client, pr_event("reopened"), delivery="other").json()["status"] == "duplicate"


def test_webhook_rejects_malformed_payload(hook):
    client, _ = hook
    assert post(client, {"action": "opened", "pull_request": {}}).status_code == 400
    assert post(client, pr_event(sha="not-a-sha")).status_code == 400


# ---------------------------------------------------------------- PR gate end to end


def make_pr_orch(tmp_path, make_finding, *, critical=True, gh=None, reviewers=""):
    memory = InMemoryMemory()
    gh = gh or FakeGitHub()
    payload = static_payload(make_finding, critical=critical)

    async def factory():
        return Toolbox(FILES, payload)

    st = settings(override_reviewers=reviewers, public_base_url="https://cg.example")
    model = Model()
    rt = Runtime(
        settings=st,
        model_factory=lambda: model,
        memory_factory=lambda: memory,
        toolbox_factory=factory,
        github_factory=lambda: gh,
    )
    deps = Deps(
        agents=LocalAgents.shared(rt),
        memory=memory,
        reports=LocalReportStore(tmp_path / "r"),
        settings=st,
        github=gh,
    )
    return Orchestrator(build_graph(deps, InMemorySaver()), deps), memory, gh


async def _run_pr(orch, **kw):
    scan_id = await orch.start(
        source={"local": "x"},
        repo="octo-shop-pr7",
        mode="pr",
        files=["shop/db.py"],
        pr={**PR, "check_run_id": 777},
        memory_repo="octo/shop",
        scan_id="pr-octo-shop-7-aaaa",
        **kw,
    )
    await orch.wait(scan_id)
    return scan_id, await orch.status(scan_id)


def test_blocked_pr_is_posted_then_override_is_recorded(tmp_path, make_finding):
    orch, memory, gh = make_pr_orch(tmp_path, make_finding, reviewers="lead")

    async def go():
        scan_id, st = await _run_pr(orch)
        assert st["status"] == "awaiting_review"
        assert gh.last("update_check_run")["conclusion"] == "failure"
        assert gh.last("submit_review")["event"] == "REQUEST_CHANGES"
        assert "https://cg.example/ui/#/scan/" in gh.last("submit_review")["body"]
        await orch.review(
            scan_id,
            {"action": "override", "reviewer": "lead", "reason": "risk accepted for the release"},
        )
        await orch.wait(scan_id)
        return scan_id

    scan_id = asyncio.run(go())
    assert gh.last("update_check_run")["conclusion"] == "success"
    assert gh.last("submit_review")["event"] == "APPROVE"
    run = next(r for r in memory.runs("octo/shop") if r.id == scan_id)
    assert run.decision["override"]["reviewer"] == "lead"  # stored in memory (Cosmos)
    assert run.pr["number"] == 7


def test_clean_pr_is_approved(tmp_path, make_finding):
    orch, _, gh = make_pr_orch(tmp_path, make_finding, critical=False)
    _, st = asyncio.run(_run_pr(orch))
    assert st["status"] == "completed"
    assert gh.last("update_check_run")["conclusion"] == "success"
    assert gh.last("submit_review")["event"] == "APPROVE"


def test_publish_failure_fails_closed_on_github(tmp_path, make_finding):
    gh = FakeGitHub(fail_on={"submit_review"})
    orch, _, _ = make_pr_orch(tmp_path, make_finding, critical=False, gh=gh)
    _, st = asyncio.run(_run_pr(orch))
    assert st["status"] == "failed" and st["decision"]["decision"] == "block"
    # the fail node tried to post the failure itself
    assert [t for t in gh.tools() if t == "update_check_run"][-1:] == ["update_check_run"]
    assert gh.last("update_check_run")["conclusion"] == "failure"


def test_feedback_for_the_repository_applies_to_pr_scans(tmp_path, make_finding):
    orch, memory, gh = make_pr_orch(tmp_path, make_finding)
    sqli = make_finding(
        id="SEM-1",
        file_path="shop/db.py",
        start_line=8,
        end_line=8,
        evidence=static_payload(make_finding)["findings"][0]["evidence"],
        source="semgrep",
        rule_id="cg-sql",
        validated=False,
    )
    memory.add_feedback(
        FeedbackEntry(
            repo="octo/shop",
            decision="accepted_risk",
            fingerprint=sqli.fingerprint(),
            reason="legacy",
            user="lead",
        )
    )
    _, st = asyncio.run(_run_pr(orch))
    assert st["status"] == "completed"
    assert gh.last("submit_review")["event"] == "APPROVE"
