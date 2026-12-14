"""Phase 7 checkpoint: scan the same repository twice with memory.

1. Scan the seeded repository (run 1).
2. A developer marks one finding as a false positive through the feedback API.
3. Scan again (run 2). The second report must tag earlier findings as 'existing', and
   the false positive must be gone from the main list but listed under 'suppressed'.

    docker compose up -d
    python scripts/phase7_checkpoint.py

Uses Cosmos DB when COSMOS_ENDPOINT is set. Each execution uses a fresh repository id so
results do not depend on earlier runs.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from common.config import get_settings  # noqa: E402
from common.logging import configure_logging  # noqa: E402
from services.feedback_api.app import create_app  # noqa: E402
from services.memory.store import CosmosMemory, memory_from_settings  # noqa: E402
from services.scan_pipeline.__main__ import summary_lines  # noqa: E402
from services.scan_pipeline.pipeline import run_pipeline  # noqa: E402
from services.scanner_agent.llm import chat_model  # noqa: E402
from services.scanner_agent.toolbox import Budget, McpToolbox  # noqa: E402

OUT = Path("evaluation/results/phase7")
TARGET_RULE = "F401"  # unused import in shop/settings.py: a stable static finding


async def scan(repo: str, memory, label: str):
    s = get_settings()
    toolbox = await McpToolbox.connect(
        s.repo_mcp_url or "http://localhost:8101/mcp",
        s.analysis_mcp_url or "http://localhost:8102/mcp",
        Budget(max_tool_calls=s.max_tool_calls * 2, seconds=s.scan_timeout_seconds),
    )
    await toolbox.import_local_repo("seeded_repo", repo)
    result = await run_pipeline(repo, toolbox=toolbox, model=chat_model(), memory=memory)
    (OUT / f"report_{label}.json").write_text(
        json.dumps(result.report.model_dump(mode="json"), indent=1), encoding="utf-8"
    )
    return result


async def checkpoint() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    memory = memory_from_settings()
    store = "Cosmos DB" if isinstance(memory, CosmosMemory) else "in-memory store"
    repo = f"seeded-{uuid.uuid4().hex[:6]}"
    lines = [f"# Phase 7 checkpoint ({store}, repository id `{repo}`)", ""]

    first = await scan(repo, memory, "run1")
    lines += ["## Run 1", "", "```", *summary_lines(first), "```", ""]

    target = next(f for f in first.report.findings if f.rule_id == TARGET_RULE)
    api_token = secrets.token_urlsafe(16)  # per-run token: the API requires one
    client = TestClient(create_app(memory, token=api_token))
    response = client.post(
        "/feedback",
        headers={"Authorization": f"Bearer {api_token}"},
        json={
            "repo": repo,
            "decision": "false_positive",
            "finding_id": target.id,
            "user": "dev@example.com",
            "reason": "json is imported for a plugin hook loaded at runtime",
        },
    )
    response.raise_for_status()
    entry = response.json()
    lines += [
        "## Feedback",
        "",
        f"`POST /feedback` → {response.status_code}: `{target.id}` ({target.title}) marked "
        f"`{entry['decision']}` by {entry['user']} at {entry['created_at']}, "
        f"fingerprint `{entry['fingerprint']}`.",
        "",
    ]

    second = await scan(repo, memory, "run2")
    lines += ["## Run 2", "", "```", *summary_lines(second), "```", ""]

    r1, r2 = first.report, second.report
    fp1 = {f.fingerprint(): f for f in r1.findings}
    carried = [f for f in r2.findings if f.fingerprint() in fp1]
    wrong_tag = [f.id for f in carried if r2.changes.get(f.id) != "existing"]
    in_main = any(f.fingerprint() == target.fingerprint() for f in r2.findings)
    in_appendix = any(f.fingerprint() == target.fingerprint() for f in r2.suppressed)
    static_ids = {f.fingerprint() for f in r1.findings if f.source != "llm"}
    static_carried = [f for f in carried if f.fingerprint() in static_ids]
    checks = {
        "findings from run 1 are tagged 'existing' in run 2": bool(carried) and not wrong_tag,
        "false positive is not in the main list": not in_main,
        "false positive is listed under 'suppressed'": in_appendix,
        "run 2 report passes the mechanical checks": second.report_verdict.approved,
    }
    lines += [
        "## Checks",
        "",
        *[f"- {'PASS' if ok else 'FAIL'}: {name}" for name, ok in checks.items()],
        "",
        f"Run 2: {r2.summary.existing} existing ({len(static_carried)} from static analysers), "
        f"{r2.summary.new} new, {r2.summary.fixed} fixed since run 1, "
        f"{r2.summary.suppressed} suppressed. New and fixed entries come from LLM findings "
        "whose quoted code differs between runs, which changes their fingerprint.",
        "",
        f"Runs stored for `{repo}`: {len(memory.runs(repo))}; findings in memory: "
        f"{len(memory.findings(repo))}.",
    ]
    (OUT / "checkpoint.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if all(checks.values()) else 1


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    configure_logging()
    return asyncio.run(checkpoint())  # one event loop for both scans


if __name__ == "__main__":
    sys.exit(main())
