"""Run the Microsoft Agent Framework track.

    docker compose up -d repo-mcp analysis-mcp github-mcp
    python -m services.maf workflow --variant sequential
    python -m services.maf workflow --variant concurrent
    python -m services.maf pr-gate                         # dry run: GitHub calls recorded
    python -m services.maf pr-gate --live --repo OWNER/NAME --pr 2

Results go to evaluation/results/phase11/.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
import uuid
from pathlib import Path

from common.config import get_settings
from common.logging import configure_logging

OUT = Path("evaluation/results/phase11")


async def run_workflow(args) -> dict:
    from agent_framework import FileCheckpointStorage

    from services.agents.gateway import LocalAgents
    from services.agents.runtime import runtime_for
    from services.maf.workflows import ScanRequest, concurrent_workflow, sequential_workflow
    from services.scanner_agent.toolbox import Budget, McpToolbox

    s = get_settings()
    agents = LocalAgents(lambda agent: runtime_for(agent, s))

    async def toolbox():
        return await McpToolbox.connect(
            s.repo_mcp_url or "http://localhost:8101/mcp",
            s.analysis_mcp_url or "http://localhost:8102/mcp",
            Budget(max_tool_calls=200, seconds=600),
        )

    storage = FileCheckpointStorage(str(Path(".state/maf-checkpoints")))
    wf = (
        sequential_workflow(agents, checkpoint_storage=storage)
        if args.variant == "sequential"
        else concurrent_workflow(agents, toolbox, checkpoint_storage=storage)
    )
    started = time.monotonic()
    result = await wf.run(
        ScanRequest(f"maf-{uuid.uuid4().hex[:8]}", args.repo_id, {"local": args.local})
    )
    outcome = result.get_outputs()[0]
    checkpoints = await storage.list_checkpoints(workflow_name=wf.name)
    summary = {
        "variant": args.variant,
        "seconds": round(time.monotonic() - started, 1),
        "decision": outcome.decision["decision"],
        "reasons": outcome.decision["reasons"],
        "findings": len(outcome.findings),
        "complete": outcome.complete,
        "branches": outcome.branches,
        "checkpoints": len(checkpoints),
        "errors": outcome.errors,
    }
    if args.score:
        from common.models import Finding
        from evaluation.evaluate import load_ground_truth, score

        sc = score([Finding.model_validate(f) for f in outcome.findings], load_ground_truth())
        summary["score"] = {
            "matched": len(sc.matched),
            "false_positives": len(sc.false_positives),
            "recall": round(sc.recall, 3),
            "precision": round(sc.precision, 3),
        }
    return summary


async def run_pr_gate(args) -> dict:
    from agent_framework import tool

    from services.maf.pr_gate import MafPrGate, chat_client, github_tool

    s = get_settings()
    findings = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    findings = findings.get("findings", findings) if isinstance(findings, dict) else findings
    recorded: list[dict] = []
    if args.live:
        import httpx

        token = _env("GITHUB_TOKEN")
        pr_data = httpx.get(
            f"https://api.github.com/repos/{args.repo}/pulls/{args.pr}",
            headers={"Authorization": f"Bearer {token}"},
            timeout=30,
        ).json()
        owner, name = args.repo.split("/")
        pr = {"owner": owner, "repo": name, "number": args.pr, "head_sha": pr_data["head"]["sha"]}
        tools = github_tool(s)
    else:
        pr = {"owner": "octo", "repo": "demo", "number": 1, "head_sha": "d" * 40}

        def record(name: str, args: dict) -> str:
            recorded.append({"tool": name, "args": args})
            return json.dumps({"ok": True, "dry_run": True})

        # same signatures as the github-mcp tools; calls are recorded, not sent
        @tool(name="create_commit_status", description="Set the commit status (dry run)")
        def create_commit_status(
            owner: str,
            repo: str,
            sha: str,
            state: str,
            description: str,
            target_url: str | None = None,
        ) -> str:
            return record(
                "create_commit_status", {"sha": sha, "state": state, "description": description}
            )

        @tool(name="update_check_run", description="Complete the check run (dry run)")
        def update_check_run(
            owner: str,
            repo: str,
            check_run_id: int,
            status: str,
            conclusion: str | None = None,
            title: str = "",
            summary: str = "",
            annotations: list[dict] | None = None,
        ) -> str:
            return record("update_check_run", {"conclusion": conclusion})

        @tool(name="submit_review", description="Submit the pull request review (dry run)")
        def submit_review(
            owner: str, repo: str, number: int, event: str, body: str, commit_id: str | None = None
        ) -> str:
            return record("submit_review", {"event": event, "body": body[:300]})

        tools = [create_commit_status, update_check_run, submit_review]
    gate = MafPrGate(chat_client(s), tools)
    result = await gate.run(pr, findings, scan_ok=True, report_url=None)
    result["mode"] = "live" if args.live else "dry-run"
    result["recorded_calls"] = [c["tool"] for c in recorded]
    result["plan"] = [step["tool"] for step in result["plan"]]
    return result


def _env(name: str) -> str:
    for line in Path(".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    return ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Microsoft Agent Framework track")
    sub = parser.add_subparsers(dest="command", required=True)
    w = sub.add_parser("workflow")
    w.add_argument("--variant", choices=["sequential", "concurrent"], default="sequential")
    w.add_argument("--local", default="seeded_repo")
    w.add_argument("--repo-id", default="seeded-maf")
    w.add_argument("--score", action="store_true")
    g = sub.add_parser("pr-gate")
    g.add_argument("--findings", default="evaluation/results/phase6/report_scan1.json")
    g.add_argument("--live", action="store_true")
    g.add_argument("--repo")
    g.add_argument("--pr", type=int)
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    configure_logging("WARNING")
    if args.command == "workflow":
        result = asyncio.run(run_workflow(args))
        name = f"maf_workflow_{args.variant}.json"
    else:
        if args.live and not (args.repo and args.pr):
            parser.error("--live needs --repo and --pr")
        result = asyncio.run(run_pr_gate(args))
        name = f"maf_pr_gate_{result['mode']}.json"
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(json.dumps(result, indent=1)[:3000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
