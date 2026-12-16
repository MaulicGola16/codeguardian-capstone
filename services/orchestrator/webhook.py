"""GitHub webhook intake (Phase 10).

    POST /webhooks/github

1. Verify X-Hub-Signature-256 (HMAC-SHA256 of the raw body with WEBHOOK_SECRET) before
   reading anything else. No secret configured: every delivery is refused.
2. Ignore everything except pull_request opened, synchronize and reopened (and ping).
3. Deduplicate by X-GitHub-Delivery (stored in Cosmos) and by commit: one scan per
   pull request head commit.
4. Reply 202 at once; in the background mark the check as in progress, fetch the
   changed files and the diff through github-mcp, and start the workflow in PR mode.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import re

from fastapi import HTTPException, Request, status

from common.logging import get_logger
from services.pr_gate_agent.publisher import GitHubTools, publish_failure, start_check

log = get_logger(__name__)

PR_ACTIONS = {"opened", "synchronize", "reopened"}
MAX_PR_FILES = 300


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    if not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(header, expected)


def scan_id_for(owner: str, repo: str, number: int, sha: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9-]", "-", f"{owner}-{repo}")[:50]
    return f"pr-{slug}-{int(number)}-{sha[:12]}"


def workspace_id_for(owner: str, repo: str, number: int) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "-", f"{owner}-{repo}-pr{int(number)}")[:100]


def parse_pull_request(payload: dict) -> dict:
    """The fields the gate needs; raises KeyError/ValueError on malformed payloads."""
    pr = payload["pull_request"]
    full = payload["repository"]["full_name"]
    owner, repo = full.split("/", 1)
    head_repo = (pr.get("head") or {}).get("repo") or {}
    sha = pr["head"]["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("bad head sha")
    return {
        "owner": owner,
        "repo": repo,
        "full_name": full,
        "number": int(pr["number"]),
        "head_sha": sha,
        "head_ref": pr["head"]["ref"],
        "clone_url": head_repo.get("clone_url") or payload["repository"]["clone_url"],
        "html_url": pr.get("html_url"),
        "draft": bool(pr.get("draft")),
    }


async def intake(orch, gh: GitHubTools, pr: dict, scan_id: str, report_url: str | None) -> None:
    """Start check, fetch changed files and diff, start the PR-mode workflow."""
    try:
        pr = await start_check(gh, pr, report_url)
        files = await gh.call(
            "get_pr_files", {"owner": pr["owner"], "repo": pr["repo"], "number": pr["number"]}
        )
        changed = [f["filename"] for f in files if f.get("status") != "removed"][:MAX_PR_FILES]
        try:
            diff = await gh.call(
                "get_pr_diff", {"owner": pr["owner"], "repo": pr["repo"], "number": pr["number"]}
            )
        except Exception:  # noqa: BLE001 - very large diffs: scan changed files only
            diff = None
        await orch.start(
            source={"url": pr["clone_url"], "ref": pr["head_ref"]},
            repo=workspace_id_for(pr["owner"], pr["repo"], pr["number"]),
            mode="pr",
            files=changed,
            pr=pr,
            diff=diff,
            memory_repo=pr["full_name"],
            scan_id=scan_id,
        )
        log.info(
            "pull request scan started",
            extra={"scan_id": scan_id, "files": len(changed), "pr": pr["number"]},
        )
    except Exception as exc:  # noqa: BLE001 - fail closed on GitHub
        log.warning("pull request intake failed", extra={"scan_id": scan_id, "error": str(exc)})
        try:
            await publish_failure(gh, pr, f"intake failed: {exc}")
        except Exception:  # noqa: BLE001
            log.exception("could not report intake failure")


def register(app, get_orch, get_settings_, get_github) -> None:
    tasks: set[asyncio.Task] = set()

    @app.post("/webhooks/github", status_code=status.HTTP_202_ACCEPTED)
    async def github_webhook(request: Request) -> dict:
        from common import telemetry

        event = request.headers.get("X-GitHub-Event", "")
        with telemetry.span(
            "webhook.github", event=event, delivery_id=request.headers.get("X-GitHub-Delivery")
        ) as sp:
            result = await _handle(request, event)
            sp.set_attribute("cg.outcome", result.get("status", ""))
            telemetry.record_webhook(event, result.get("status", "accepted"))
            if result.get("pr_number"):
                sp.set_attribute("cg.pr_number", result["pr_number"])
                sp.set_attribute("cg.repository", result.get("repository", ""))
            return {k: v for k, v in result.items() if k not in ("pr_number", "repository")}

    async def _handle(request: Request, event: str) -> dict:
        from common import telemetry

        s = get_settings_()
        secret = s.webhook_secret.get_secret_value() if s.webhook_secret else ""
        body = await request.body()
        if not secret:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "webhook secret not set")
        if not verify_signature(secret, body, request.headers.get("X-Hub-Signature-256")):
            telemetry.record_webhook(event, "bad_signature")
            telemetry.record_error("WEBHOOK_BAD_SIGNATURE")
            log.warning(
                "webhook.bad_signature",
                extra={"error_code": "WEBHOOK_BAD_SIGNATURE", "event": event},
            )
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad signature")

        delivery = request.headers.get("X-GitHub-Delivery", "")
        if event == "ping":
            return {"status": "pong"}
        try:
            payload = await request.json()
        except ValueError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid JSON") from exc
        if event != "pull_request" or payload.get("action") not in PR_ACTIONS:
            return {"status": "ignored", "event": event, "action": payload.get("action")}
        try:
            pr = parse_pull_request(payload)
        except (KeyError, ValueError, TypeError, AttributeError) as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "not a pull request payload") from exc
        if pr["draft"]:
            return {"status": "ignored", "reason": "draft pull request"}

        orch = get_orch()
        if delivery and orch.deps.memory.seen_delivery(pr["full_name"], delivery):
            return {"status": "duplicate", "delivery": delivery}
        scan_id = scan_id_for(pr["owner"], pr["repo"], pr["number"], pr["head_sha"])
        if await orch.exists(scan_id):
            return {"status": "duplicate", "scan_id": scan_id}
        gh = get_github()
        if gh is None:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "github-mcp not configured")
        task = asyncio.create_task(intake(orch, gh, pr, scan_id, orch.deps.report_url(scan_id)))
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        return {
            "status": "accepted",
            "scan_id": scan_id,
            "links": {"self": f"/scans/{scan_id}"},
            "pr_number": pr["number"],
            "repository": pr["full_name"],
        }
