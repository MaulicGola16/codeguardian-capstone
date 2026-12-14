"""Phase 14: sample reports (JSON, HTML, PDF) for the seeded repository.

    docker compose up -d repo-mcp analysis-mcp
    python scripts/phase14_sample_report.py

Runs one full scan of evaluation/seeded_repo through the LangGraph orchestrator
in-process (live gpt-4.1-mini, real MCP servers, in-process memory so Cosmos DB is not
touched), then writes the stored report and its renderings to evaluation/results/phase14/
as sample_report.json, sample_report.html and sample_report.pdf, and scores it against
the ground truth.
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from langgraph.checkpoint.memory import MemorySaver  # noqa: E402
from render_report import html_to_pdf  # noqa: E402

from common.config import get_settings  # noqa: E402
from common.logging import configure_logging  # noqa: E402
from common.models import Finding  # noqa: E402
from common.report_html import render_html  # noqa: E402
from evaluation.evaluate import format_report, load_ground_truth, score  # noqa: E402
from services.agents.gateway import gateway_from_settings  # noqa: E402
from services.memory.store import InMemoryMemory  # noqa: E402
from services.orchestrator.graph import Deps, build_graph  # noqa: E402
from services.orchestrator.service import Orchestrator  # noqa: E402
from services.orchestrator.storage import LocalReportStore  # noqa: E402

OUT = Path("evaluation/results/phase14")


async def scan() -> tuple[dict, dict]:
    s = get_settings()
    deps = Deps(
        agents=gateway_from_settings(s),
        memory=InMemoryMemory(),
        reports=LocalReportStore(Path(tempfile.mkdtemp(prefix="cg-sample-"))),
        settings=s,
    )
    orch = Orchestrator(build_graph(deps, MemorySaver()), deps)
    scan_id = await orch.start(source={"local": "seeded_repo"}, repo="seeded-repo", mode="full")
    await orch.wait(scan_id)
    status = await orch.status(scan_id) or {}
    return deps.reports.load(scan_id) or {}, status


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    configure_logging("WARNING")
    OUT.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    report, status = asyncio.run(scan())
    if not report:
        print(f"no report: status {status.get('status')}, errors {status.get('errors')}")
        return 1
    (OUT / "sample_report.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    (OUT / "sample_report.html").write_text(render_html(report), encoding="utf-8")
    html_to_pdf(OUT / "sample_report.html", OUT / "sample_report.pdf")
    sc = score([Finding.model_validate(f) for f in report["findings"]], load_ground_truth())
    print(
        f"scan {report['scan_id']}: {time.monotonic() - started:.0f} s, "
        f"{report['summary']['total']} findings"
    )
    print(format_report(sc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
