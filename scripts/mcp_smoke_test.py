"""End-to-end check of the running MCP servers (Phase 3 checkpoint).

Talks to the servers over streamable HTTP like an agent would: imports the seeded
repository through repo-mcp, reads a line range, runs every analyser through
analysis-mcp, and scores the findings against the ground truth.

    docker compose up -d
    python scripts/mcp_smoke_test.py [--out findings.json]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.models import Finding  # noqa: E402
from evaluation.evaluate import format_report, load_ground_truth, score  # noqa: E402

REPO_MCP = "http://localhost:8101/mcp"
ANALYSIS_MCP = "http://localhost:8102/mcp"
GITHUB_MCP = "http://localhost:8103/mcp"


async def call(url: str, tool: str, args: dict) -> object:
    async with streamablehttp_client(url) as (read, write, _), ClientSession(read, write) as s:
        await s.initialize()
        result = await s.call_tool(tool, args)
    # Raise only after the session has closed, so the error is not wrapped in a task group.
    if result.isError:
        raise RuntimeError(f"{tool} failed: {result.content[0].text}")
    if result.structuredContent is not None:
        return result.structuredContent.get("result", result.structuredContent)
    return json.loads(result.content[0].text)


async def tools(url: str) -> list[str]:
    async with streamablehttp_client(url) as (read, write, _), ClientSession(read, write) as s:
        await s.initialize()
        return sorted(t.name for t in (await s.list_tools()).tools)


async def main(out: Path | None) -> int:
    for name, url in [
        ("repo-mcp", REPO_MCP),
        ("analysis-mcp", ANALYSIS_MCP),
        ("github-mcp", GITHUB_MCP),
    ]:
        print(f"{name}: {', '.join(await tools(url))}")

    imported = await call(
        REPO_MCP, "import_local_repo", {"source": "seeded_repo", "repo_id": "seeded"}
    )
    print(f"\nimported: {imported}")
    print(
        await call(
            REPO_MCP, "read_file", {"repo": "seeded", "path": "shop/db.py", "start": 15, "end": 17}
        )
    )
    try:
        await call(REPO_MCP, "read_file", {"repo": "seeded", "path": "../../etc/passwd"})
        print("PATH TRAVERSAL NOT BLOCKED")
        return 1
    except RuntimeError as exc:
        print(f"path traversal blocked: {str(exc)[:80]}")

    result = await call(ANALYSIS_MCP, "run_all_analysers", {"repo": "seeded"})
    print("\nanalysers:")
    for t in result["tools"]:
        print(
            f"  {t['tool']:10} {t['status']:11} {t['findings']:2} findings  {t['seconds']}s"
            + (f"  ({t['error']})" if t["error"] else "")
        )
    findings = [Finding.model_validate(f) for f in result["findings"]]
    if out:
        out.write_text(json.dumps(result["findings"], indent=1), encoding="utf-8")
    print(f"\n{len(findings)} findings after de-duplication; complete={result['complete']}\n")
    print(format_report(score(findings, load_ground_truth())))
    return 0 if result["complete"] else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    sys.exit(asyncio.run(main(parser.parse_args().out)))
