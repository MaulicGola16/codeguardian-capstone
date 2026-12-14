"""Run the scan pipeline with memory.

    docker compose up -d
    python -m services.scan_pipeline --local seeded_repo --repo-id seeded
    python -m services.scan_pipeline --url https://github.com/org/repo --ref main

Memory is Cosmos DB when COSMOS_ENDPOINT is set, otherwise an in-memory store (which
forgets everything when the process ends).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from common.config import get_settings
from common.logging import configure_logging
from services.memory.store import memory_from_settings
from services.scan_pipeline.pipeline import PipelineResult, run_pipeline
from services.scanner_agent.llm import chat_model
from services.scanner_agent.toolbox import Budget, McpToolbox


async def connect(args: argparse.Namespace):
    s = get_settings()
    budget = Budget(max_tool_calls=s.max_tool_calls * 2, seconds=s.scan_timeout_seconds)
    toolbox = await McpToolbox.connect(
        s.repo_mcp_url or "http://localhost:8101/mcp",
        s.analysis_mcp_url or "http://localhost:8102/mcp",
        budget,
    )
    if args.local:
        info = await toolbox.import_local_repo(args.local, args.repo_id)
    else:
        info = await toolbox.clone_repo(args.url, args.ref, args.repo_id)
    return toolbox, info["repo_id"]


async def run(args: argparse.Namespace, memory) -> PipelineResult:
    toolbox, repo = await connect(args)
    return await run_pipeline(
        repo,
        toolbox=toolbox,
        model=chat_model(),
        memory=memory,
        only_files=args.files,
        judge_report=args.judge_report,
    )


def summary_lines(result: PipelineResult) -> list[str]:
    r = result.report
    s = r.summary
    lines = [
        f"run {result.run_id}: {s.total} findings ({s.new} new, {s.existing} existing), "
        f"{s.fixed} fixed since last scan, {s.suppressed} suppressed; "
        f"complete={result.complete}; report checks "
        f"{'passed' if result.report_verdict.approved else 'FAILED'}",
    ]
    for f in r.findings:
        lines.append(
            f"  [{r.changes.get(f.id, '?'):8}] {f.severity.value:8} {f.file_path}:{f.start_line}"
            f"  {f.title[:70]}  ({f.id})"
        )
    for f in r.fixed:
        lines.append(f"  [fixed   ] {f.file_path}:{f.start_line}  {f.title[:70]}  ({f.id})")
    for f in r.suppressed:
        lines.append(f"  [suppressed] {f.file_path}:{f.start_line}  {f.title[:70]}  ({f.id})")
    for d in result.report_verdict.errors:
        lines.append(f"  report defect: {d.check} {d.finding_id or ''} {d.message}")
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CodeGuardian scan pipeline with memory")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--local")
    source.add_argument("--url")
    parser.add_argument("--ref", default=None)
    parser.add_argument("--repo-id", default=None)
    parser.add_argument("--files", nargs="*", default=None)
    parser.add_argument("--judge-report", action="store_true", help="add LLM report checks")
    parser.add_argument("--out", type=Path, default=None, help="write the report JSON here")
    args = parser.parse_args(argv)
    if args.local and not args.repo_id:
        parser.error("--repo-id is required with --local")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    configure_logging()

    result = asyncio.run(run(args, memory_from_settings()))
    print("\n".join(summary_lines(result)))
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(
            json.dumps(result.report.model_dump(mode="json"), indent=1), encoding="utf-8"
        )
        print(f"report written to {args.out}")
    return 0 if result.complete else 1


if __name__ == "__main__":
    sys.exit(main())
