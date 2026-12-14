"""Manage and test the Foundry-hosted report-validator agent.

    python -m services.foundry check    # can this identity use the Foundry project?
    python -m services.foundry create   # create / add a version of report-validator
    python -m services.foundry test --report evaluation/results/phase6/report_scan1.json \
        --local seeded_repo --repo-id seeded

``test`` validates a good report and a corrupted copy through the Foundry agent (the
Orchestrator path), like the playground test in the guide, and writes the verdicts to
evaluation/results/phase11/foundry_validation.json.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from common.config import get_settings
from common.logging import configure_logging
from services.foundry.report_validator import (
    AGENT_NAME,
    FoundryReportValidator,
    ensure_agent,
    project_client,
)

OUT = Path("evaluation/results/phase11")


def check() -> int:
    client = project_client()
    try:
        agents = [a.name for a in client.agents.list()]
    except Exception as exc:  # noqa: BLE001 - explain the missing role
        print(f"cannot list agents: {str(exc)[:400]}")
        print("The signed-in identity needs the 'Azure AI User' role on the Foundry resource.")
        return 1
    print(f"Foundry project reachable; agents: {agents}")
    return 0


async def test(args) -> int:
    from services.report_validator_agent.__main__ import corrupt
    from services.scanner_agent.toolbox import Budget, McpToolbox

    s = get_settings()
    toolbox = await McpToolbox.connect(
        s.repo_mcp_url or "http://localhost:8101/mcp",
        s.analysis_mcp_url or "http://localhost:8102/mcp",
        Budget(max_tool_calls=500, seconds=600),
    )
    if args.local:
        await toolbox.import_local_repo(args.local, args.repo_id)
    report = json.loads(args.report.read_text(encoding="utf-8"))
    validator = FoundryReportValidator(toolbox, settings=s)
    results = {}
    for name, rep in [("good", report), ("corrupted", corrupt(report))]:
        verdict = await validator.validate(rep, args.repo_id or report.get("repo"))
        results[name] = verdict
        errors = [d for d in verdict["defects"] if d["level"] == "error"]
        print(
            f"{name}: {'APPROVED' if verdict['approved'] else 'REJECTED'} "
            f"({len(errors)} errors) via {verdict['validated_by']}"
        )
        for d in verdict["defects"]:
            print(
                f"  {d['level']:7} {d['source']:10} {d['check']:24} "
                f"{d.get('finding_id') or '-':18} {d['message'][:100]}"
            )
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "foundry_validation.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    ok = not results["corrupted"]["approved"]
    print(f"\ncorrupted report {'rejected' if ok else 'NOT rejected'} by the Foundry agent path")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"Foundry agent '{AGENT_NAME}'")
    parser.add_argument("command", choices=["check", "create", "test"])
    parser.add_argument(
        "--report", type=Path, default=Path("evaluation/results/phase6/report_scan1.json")
    )
    parser.add_argument("--local", default="seeded_repo")
    parser.add_argument("--repo-id", default="seeded")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    configure_logging()
    if args.command == "check":
        return check()
    if args.command == "create":
        print(ensure_agent(project_client()))
        return 0
    return asyncio.run(test(args))


if __name__ == "__main__":
    sys.exit(main())
