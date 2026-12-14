"""Validate a report draft, and optionally prove the checks catch a corrupted copy.

    docker compose up -d
    python -m services.report_validator_agent --report evaluation/results/report_run1.json \
        --local seeded_repo --repo-id seeded --corrupt

``--corrupt`` also validates a deliberately broken copy (a fake file path, a wrong line
range, a wrong summary count and a duplicate finding) and fails if any is not caught.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import json
import sys
from pathlib import Path

from common.config import get_settings
from common.logging import configure_logging
from services.report_validator_agent.agent import ReportValidator, ReportVerdict
from services.scanner_agent.llm import chat_model
from services.scanner_agent.toolbox import Budget, McpToolbox

EXPECTED_CORRUPTION_CHECKS = {
    "path_not_found",
    "line_out_of_range",
    "summary_mismatch",
    "duplicate_id",
}


def corrupt(report: dict) -> dict:
    """A copy with four planted defects the validator must find."""
    bad = copy.deepcopy(report)
    findings = bad["findings"]
    if len(findings) < 2:
        raise SystemExit("report needs at least two findings to corrupt")
    findings[0]["file_path"] = "shop/payments_v2.py"  # file that does not exist
    findings[1]["start_line"] = 900  # beyond the end of the file
    findings[1]["end_line"] = 901
    findings.append(copy.deepcopy(findings[-1]))  # duplicate finding (same id)
    bad["summary"]["total"] = len(findings) - 3  # wrong count
    return bad


async def run(args: argparse.Namespace, reports: dict[str, dict]) -> dict[str, ReportVerdict]:
    s = get_settings()
    budget = Budget(max_tool_calls=s.max_tool_calls * 2, seconds=s.scan_timeout_seconds)
    toolbox = await McpToolbox.connect(
        s.repo_mcp_url or "http://localhost:8101/mcp",
        s.analysis_mcp_url or "http://localhost:8102/mcp",
        budget,
    )
    if args.local:
        await toolbox.import_local_repo(args.local, args.repo_id)
    validator = ReportValidator(toolbox, None if args.no_llm else chat_model(s))
    return {
        name: await validator.validate(report, args.repo_id or report.get("repo"))
        for name, report in reports.items()
    }


def show(name: str, verdict: ReportVerdict) -> None:
    status = "APPROVED" if verdict.approved else "REJECTED"
    print(
        f"{name}: {status} ({len(verdict.errors)} errors, "
        f"{len(verdict.defects) - len(verdict.errors)} warnings, "
        f"{verdict.findings_checked} findings, {verdict.llm_calls} LLM calls)"
    )
    for d in verdict.defects:
        print(
            f"  {d.level:7} {d.source:10} {d.check:24} {d.finding_id or '-':18} {d.message[:110]}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CodeGuardian Report Validation Agent")
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--local", help="re-import this folder from the repo-mcp import root")
    parser.add_argument("--repo-id", default=None)
    parser.add_argument("--corrupt", action="store_true", help="also check a corrupted copy")
    parser.add_argument("--no-llm", action="store_true", help="mechanical checks only")
    parser.add_argument(
        "--out", type=Path, default=Path("evaluation/results/report_validation.json")
    )
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    configure_logging()

    report = json.loads(args.report.read_text(encoding="utf-8"))
    reports = {"original": report}
    if args.corrupt:
        reports["corrupted"] = corrupt(report)
    verdicts = asyncio.run(run(args, reports))

    exit_code = 0
    payload = {"report": args.report.as_posix()}
    for name, verdict in verdicts.items():
        show(name, verdict)
        payload[name] = verdict.model_dump(mode="json")
    if args.corrupt:
        caught = {d.check for d in verdicts["corrupted"].defects}
        missed = EXPECTED_CORRUPTION_CHECKS - caught
        payload["corruption_caught"] = sorted(EXPECTED_CORRUPTION_CHECKS & caught)
        payload["corruption_missed"] = sorted(missed)
        print(
            f"\nCorrupted copy: caught {len(EXPECTED_CORRUPTION_CHECKS) - len(missed)}/"
            f"{len(EXPECTED_CORRUPTION_CHECKS)} planted defects"
            + (f"; MISSED {sorted(missed)}" if missed else "")
        )
        if missed or verdicts["corrupted"].approved:
            exit_code = 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=1), encoding="utf-8")
    print(f"\nwritten: {args.out}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
