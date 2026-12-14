"""Publish the gate result on a pull request through github-mcp (section 4.4).

    BLOCK                  check/status failure, review REQUEST_CHANGES, blocking findings
                           annotated on their lines (check runs only)
    APPROVE with warnings  check/status success, review APPROVE, warnings listed
    APPROVE                check/status success, review APPROVE
    scan failed            check/status failure with the reason; a human must re-run
    reviewer override      check/status success, review APPROVE naming the reviewer

With a GitHub App the result is a check run named "CodeGuardian AI" with annotations;
with a token it is a commit status with the same name (see github_mcp/client.py).
Used by pr-gate-agent (publish_result) and by the Orchestrator (start and failure),
each with its own github-mcp connection.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Protocol

from common.logging import mask_secrets

MAX_LISTED = 15
SEVERITY_ORDER = ["critical", "major", "minor", "info"]


class GitHubTools(Protocol):
    async def call(self, tool: str, args: dict) -> Any: ...


class McpGitHub:
    """Calls github-mcp tools over streamable HTTP (one short session per call)."""

    def __init__(self, url: str):
        self.url = url

    async def call(self, tool: str, args: dict) -> Any:
        from mcp import ClientSession
        from mcp.client.streamable_http import streamablehttp_client

        async with (
            streamablehttp_client(self.url) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            result = await session.call_tool(tool, args)
        if result.isError:
            raise RuntimeError(f"github-mcp {tool} failed: {result.content[0].text[:400]}")
        if result.structuredContent is not None:
            return result.structuredContent.get("result", result.structuredContent)
        return json.loads(result.content[0].text)


async def start_check(gh: GitHubTools, pr: dict, details_url: str | None = None) -> dict:
    """Mark the PR as being scanned: an in-progress check run, or a pending status."""
    mode = (await gh.call("get_auth_mode", {}))["mode"]
    pr = {**pr, "github_mode": mode}
    if mode == "app":
        run = await gh.call(
            "create_check_run",
            {
                "owner": pr["owner"],
                "repo": pr["repo"],
                "head_sha": pr["head_sha"],
                "details_url": details_url,
            },
        )
        pr["check_run_id"] = run["id"]
    else:
        await gh.call(
            "create_commit_status",
            {
                "owner": pr["owner"],
                "repo": pr["repo"],
                "sha": pr["head_sha"],
                "state": "pending",
                "description": "CodeGuardian AI is scanning this pull request",
                "target_url": details_url,
            },
        )
    return pr


def _counts_line(findings: list[dict]) -> str:
    c = Counter(f["severity"] for f in findings)
    return ", ".join(f"{c[s]} {s}" for s in SEVERITY_ORDER if c[s]) or "no findings"


def _finding_line(f: dict) -> str:
    ref = f.get("cwe") or f.get("rule_id") or ""
    ref = f" ({ref})" if ref else ""
    return (
        f"- **{f['severity']}** {f['category']}: {f['title']}{ref} — "
        f"`{f['file_path']}:{f['start_line']}`"
    )


def summary_markdown(decision: dict, findings: list[dict], report_url: str | None) -> str:
    blocking = set(decision.get("blocking") or [])
    pre = set(decision.get("pre_existing") or [])
    blockers = [f for f in findings if f["id"] in blocking]
    earlier = [f for f in findings if f["id"] in pre]
    others = [f for f in findings if f["id"] not in blocking | pre]
    verdict = {
        "block": "Blocked",
        "approve": "Approved",
        "approve_with_warnings": "Approved with warnings",
    }.get(decision["decision"], decision["decision"])
    lines = [f"### CodeGuardian AI: {verdict}", "", f"Findings: {_counts_line(findings)}.", ""]
    lines += [f"- {r}" for r in decision.get("reasons", [])]
    if blockers:
        lines += ["", "**Blocking findings**", *[_finding_line(f) for f in blockers[:MAX_LISTED]]]
    if earlier:
        lines += [
            "",
            "**Pre-existing** (serious, but in code this pull request did not change)",
            *[_finding_line(f) for f in earlier[:MAX_LISTED]],
        ]
    if others:
        lines += ["", "**Warnings**", *[_finding_line(f) for f in others[:MAX_LISTED]]]
    if len(findings) > 3 * MAX_LISTED:
        lines += ["", "…and more; see the full report."]
    override = decision.get("override")
    if override:
        lines += [
            "",
            f"Override by **{override.get('reviewer')}** at {override.get('at')}: "
            f"{override.get('reason')}",
        ]
    if report_url:
        lines += ["", f"[Full report]({report_url})"]
    return mask_secrets("\n".join(lines))


def annotations(decision: dict, findings: list[dict]) -> list[dict]:
    blocking = set(decision.get("blocking") or [])
    out = []
    for f in findings:
        level = "failure" if f["id"] in blocking else "warning"
        if f["severity"] == "info" and level == "warning":
            level = "notice"
        out.append(
            {
                "path": f["file_path"],
                "start_line": f["start_line"],
                "end_line": f["end_line"],
                "annotation_level": level,
                "title": f"{f['severity']}: {f['title']}"[:255],
                "message": f"{f.get('explanation', '')}\n\nFix: {f.get('suggested_fix', '')}"[
                    :4000
                ],
            }
        )
    return out


async def publish_decision(
    gh: GitHubTools, pr: dict, decision: dict, findings: list[dict], report_url: str | None
) -> dict:
    """Update the check (or status) and submit the review for a gate decision."""
    passed = decision["decision"] != "block"
    summary = summary_markdown(decision, findings, report_url)
    title = f"CodeGuardian AI: {decision['decision'].replace('_', ' ')}"
    result: dict = {"published": True}
    if pr.get("check_run_id"):
        result["check"] = await gh.call(
            "update_check_run",
            {
                "owner": pr["owner"],
                "repo": pr["repo"],
                "check_run_id": pr["check_run_id"],
                "status": "completed",
                "conclusion": "success" if passed else "failure",
                "title": title,
                "summary": summary,
                "annotations": annotations(decision, findings),
            },
        )
    else:
        description = f"{decision['decision'].replace('_', ' ')}: {_counts_line(findings)}"
        result["status"] = await gh.call(
            "create_commit_status",
            {
                "owner": pr["owner"],
                "repo": pr["repo"],
                "sha": pr["head_sha"],
                "state": "success" if passed else "failure",
                "description": description,
                "target_url": report_url,
            },
        )
    result["review"] = await gh.call(
        "submit_review",
        {
            "owner": pr["owner"],
            "repo": pr["repo"],
            "number": pr["number"],
            "event": "APPROVE" if passed else "REQUEST_CHANGES",
            "body": summary,
            "commit_id": pr["head_sha"],
        },
    )
    return result


async def publish_failure(gh: GitHubTools, pr: dict, reason: str) -> dict:
    """Fail closed on GitHub: failing check (or status) and a request for a re-run."""
    text = (
        f"### CodeGuardian AI: scan failed\n\nThe check could not complete, so the pull "
        f"request is blocked (fail closed). A human must re-run the check.\n\nReason: "
        f"{mask_secrets(reason)[:1500]}"
    )
    result: dict = {"published": True}
    if pr.get("check_run_id"):
        result["check"] = await gh.call(
            "update_check_run",
            {
                "owner": pr["owner"],
                "repo": pr["repo"],
                "check_run_id": pr["check_run_id"],
                "status": "completed",
                "conclusion": "failure",
                "title": "CodeGuardian AI: scan failed",
                "summary": text,
            },
        )
    else:
        result["status"] = await gh.call(
            "create_commit_status",
            {
                "owner": pr["owner"],
                "repo": pr["repo"],
                "sha": pr["head_sha"],
                "state": "error",
                "description": "Scan failed; re-run required",
            },
        )
    result["review"] = await gh.call(
        "submit_review",
        {
            "owner": pr["owner"],
            "repo": pr["repo"],
            "number": pr["number"],
            "event": "REQUEST_CHANGES",
            "body": text,
            "commit_id": pr["head_sha"],
        },
    )
    return result
