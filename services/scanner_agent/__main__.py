"""Run the scanner agent from the command line.

    docker compose up -d                       # repo-mcp and analysis-mcp
    python -m services.scanner_agent --local seeded_repo --repo-id seeded --score
    python -m services.scanner_agent --url https://github.com/org/repo --ref main

``--local`` imports a folder from the repo-mcp import root (``./evaluation`` in
docker-compose). The raw result (findings plus run statistics) is written as JSON.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from common.config import get_settings
from common.logging import configure_logging
from services.scanner_agent.agent import ScannerAgent, ScanResult
from services.scanner_agent.llm import chat_model
from services.scanner_agent.toolbox import Budget, McpToolbox

DEFAULT_OUT = Path("evaluation/results/scanner_raw_output.json")


async def run(args: argparse.Namespace) -> ScanResult:
    s = get_settings()
    budget = Budget(max_tool_calls=s.max_tool_calls, seconds=s.scan_timeout_seconds)
    toolbox = await McpToolbox.connect(
        args.repo_mcp or s.repo_mcp_url or "http://localhost:8101/mcp",
        args.analysis_mcp or s.analysis_mcp_url or "http://localhost:8102/mcp",
        budget,
    )
    if args.local:
        info = await toolbox.import_local_repo(args.local, args.repo_id)
    else:
        info = await toolbox.clone_repo(args.url, args.ref, args.repo_id)
    repo = info["repo_id"]
    agent = ScannerAgent(toolbox, chat_model(s), s)
    return await agent.scan(repo, only_files=args.files)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CodeGuardian Repo Scanner Agent")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--local", help="folder under the repo-mcp import root")
    source.add_argument("--url", help="https git URL to clone")
    parser.add_argument("--ref", default=None, help="branch, tag or commit for --url")
    parser.add_argument("--repo-id", default=None, help="workspace id (required with --local)")
    parser.add_argument("--files", nargs="*", default=None, help="scan only these files")
    parser.add_argument("--repo-mcp", default=None)
    parser.add_argument("--analysis-mcp", default=None)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--score", action="store_true", help="score against ground_truth.csv")
    args = parser.parse_args(argv)
    if args.local and not args.repo_id:
        parser.error("--repo-id is required with --local")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    configure_logging()

    result = asyncio.run(run(args))
    payload = result.model_dump(mode="json")
    if args.score:
        from evaluation.evaluate import format_report, load_ground_truth, score

        s = score(result.findings, load_ground_truth())
        payload["score"] = {
            "matched": len(s.matched),
            "false_positives": len(s.false_positives),
            "missed": [t.id for t in s.missed],
            "precision": round(s.precision, 3),
            "recall": round(s.recall, 3),
            "f1": round(s.f1, 3),
            "false_positive_findings": [
                {
                    "id": f.id,
                    "file": f.file_path,
                    "line": f.start_line,
                    "title": f.title,
                    "category": f.category.value,
                    "source": f.source,
                }
                for f in s.false_positives
            ],
        }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=1), encoding="utf-8")

    print(
        f"repo {result.repo}: {len(result.findings)} findings "
        f"({result.static_findings} static, {result.llm_findings} LLM, "
        f"{result.duplicates_dropped} LLM duplicates merged, {len(result.rejected)} rejected); "
        f"complete={result.complete}; {result.tool_calls} tool calls, "
        f"{result.llm_calls} LLM calls, {result.seconds}s"
    )
    for error in result.errors:
        print(f"  error: {error}")
    if args.score:
        print()
        print(format_report(s))
    print(f"\nraw output written to {args.out}")
    return 0 if result.complete else 1


if __name__ == "__main__":
    sys.exit(main())
