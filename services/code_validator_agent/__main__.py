"""Validate a scanner run and build the report draft.

    docker compose up -d
    python -m services.code_validator_agent --scan evaluation/results/scanner_run1.json \
        --local seeded_repo --repo-id seeded --score

Reads the scanner's raw output, validates every candidate finding and writes the
validation result plus a JSON report draft (input for the Report Validation Agent).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from common.config import get_settings
from common.logging import configure_logging
from common.models import Finding
from common.report import build_report
from services.code_validator_agent.memory import JsonFeedbackStore
from services.code_validator_agent.validator import CodeValidator, ValidationResult
from services.scanner_agent.llm import chat_model
from services.scanner_agent.toolbox import Budget, McpToolbox

DEFAULT_FEEDBACK = Path("evaluation/feedback.json")


async def run(args: argparse.Namespace, findings: list[Finding], scan: dict) -> ValidationResult:
    s = get_settings()
    budget = Budget(max_tool_calls=s.max_tool_calls, seconds=s.scan_timeout_seconds)
    toolbox = await McpToolbox.connect(
        s.repo_mcp_url or "http://localhost:8101/mcp",
        s.analysis_mcp_url or "http://localhost:8102/mcp",
        budget,
    )
    repo = args.repo_id or scan["repo"]
    if args.local:
        await toolbox.import_local_repo(args.local, repo)
    validator = CodeValidator(
        toolbox,
        chat_model(s),
        JsonFeedbackStore(args.feedback),
        min_confidence=args.min_confidence,
        concurrency=s.llm_concurrency,
    )
    return await validator.validate(repo, findings)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CodeGuardian Code Validation Agent")
    parser.add_argument("--scan", type=Path, required=True, help="scanner raw output JSON")
    parser.add_argument("--local", help="re-import this folder from the repo-mcp import root")
    parser.add_argument("--repo-id", default=None)
    parser.add_argument("--feedback", type=Path, default=DEFAULT_FEEDBACK)
    parser.add_argument("--min-confidence", type=float, default=0.5)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--report-out", type=Path, default=None)
    parser.add_argument("--score", action="store_true")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    configure_logging()

    scan = json.loads(args.scan.read_text(encoding="utf-8"))
    findings = [Finding.model_validate(f) for f in scan["findings"]]
    result = asyncio.run(run(args, findings, scan))
    stem = args.scan.stem.replace("scanner_", "")
    out = args.out or args.scan.with_name(f"validator_{stem}.json")
    report_out = args.report_out or args.scan.with_name(f"report_{stem}.json")

    payload = result.model_dump(mode="json")
    payload["scan_file"] = args.scan.as_posix()
    if args.score:
        from evaluation.evaluate import format_report, load_ground_truth, score

        truth = load_ground_truth()
        before = score(findings, truth)
        after = score(result.validated, truth)
        payload["score"] = {
            label: {
                "matched": len(s.matched),
                "false_positives": len(s.false_positives),
                "precision": round(s.precision, 3),
                "recall": round(s.recall, 3),
                "f1": round(s.f1, 3),
                "missed": [t.id for t in s.missed],
            }
            for label, s in (("before", before), ("after", after))
        }
        # which rejected findings were real defects (validator mistakes)?
        rejected_ids = {d.finding_id for d in result.rejected}
        payload["score"]["rejected_true_positives"] = sorted(
            fid for fid in before.matched.values() if fid in rejected_ids
        )
    expected = scan.get("expected")  # challenge sets say what should happen to each finding
    if expected:
        outcomes = {d.finding_id: f"{d.outcome}:{d.stage}" for d in result.decisions}
        checks = []
        for fid, want in sorted(expected.items()):
            got = outcomes.get(fid, "missing")
            ok = got.startswith(want) if ":" in want else got.split(":")[0] == want
            checks.append({"id": fid, "expected": want, "actual": got, "ok": ok})
        payload["challenge"] = checks
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=1), encoding="utf-8")
    report = build_report(
        result.repo,
        result.validated,
        suppressed=result.suppressed,
        scan_complete=bool(scan.get("complete")) and result.complete,
    )
    report_out.write_text(report.model_dump_json(indent=1), encoding="utf-8")

    print(
        f"{len(findings)} candidates -> {len(result.validated)} validated, "
        f"{len(result.rejected)} rejected, {len(result.suppressed)} suppressed, "
        f"{len(result.unverified)} unverified; complete={result.complete}; "
        f"{result.llm_calls} LLM calls, {result.tool_calls} tool calls, {result.seconds}s"
    )
    for d in result.decisions:
        if d.outcome != "validated":
            print(f"  {d.outcome:10} {d.stage:10} {d.file_path}:{d.finding_id}  {d.title[:60]}")
            print(f"             {d.reason[:160]}")
        elif d.severity_after != d.severity_before or d.category_after != d.category_before:
            print(
                f"  adjusted   {d.file_path}:{d.finding_id}  {d.category_before}/"
                f"{d.severity_before} -> {d.category_after}/{d.severity_after}"
            )
    for e in result.errors:
        print(f"  error: {e}")
    if expected:
        passed = sum(c["ok"] for c in payload["challenge"])
        print(f"\nChallenge: {passed}/{len(payload['challenge'])} outcomes as expected")
        for c in payload["challenge"]:
            print(
                f"  {'ok ' if c['ok'] else 'BAD'} {c['id']}: "
                f"expected {c['expected']}, got {c['actual']}"
            )
    if args.score:
        print("\nBefore validation (scanner output):")
        print(format_report(before))
        print("\nAfter validation:")
        print(format_report(after))
        if payload["score"]["rejected_true_positives"]:
            print(f"Real defects rejected: {payload['score']['rejected_true_positives']}")
    print(f"\nwritten: {out} and {report_out}")
    return 0 if result.complete else 1


if __name__ == "__main__":
    sys.exit(main())
