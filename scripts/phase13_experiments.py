"""Phase 13 experiments: prompt versions and retrieval settings on the seeded repository.

    docker compose up -d repo-mcp analysis-mcp
    python scripts/phase13_experiments.py [--reps 2]

Each configuration runs the scanner and the Code Validation Agent live (gpt-4.1-mini) and
is scored against evaluation/ground_truth.csv after validation. Results go to
evaluation/results/phase13/experiments.{json,md}.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.config import get_settings  # noqa: E402
from common.logging import configure_logging  # noqa: E402
from common.models import Category  # noqa: E402
from common.telemetry import token_cost  # noqa: E402
from evaluation.evaluate import load_ground_truth, score  # noqa: E402
from services.code_validator_agent.memory import InMemoryFeedbackStore  # noqa: E402
from services.code_validator_agent.validator import CodeValidator  # noqa: E402
from services.scanner_agent.agent import ScannerAgent  # noqa: E402
from services.scanner_agent.llm import chat_model  # noqa: E402
from services.scanner_agent.toolbox import Budget, McpToolbox  # noqa: E402

OUT = Path("evaluation/results/phase13")
CONFIGS = [
    {"name": "P1: prompt v1, RAG top-4", "scanner_prompt_version": "v1", "rag_top_k": 4},
    {"name": "P2: prompt v2, RAG top-4 (current)", "scanner_prompt_version": "v2", "rag_top_k": 4},
    {"name": "R0: prompt v2, no RAG", "scanner_prompt_version": "v2", "rag_top_k": 0},
    {"name": "R3: prompt v2, RAG top-3", "scanner_prompt_version": "v2", "rag_top_k": 3},
    {"name": "R6: prompt v2, RAG top-6", "scanner_prompt_version": "v2", "rag_top_k": 6},
]


async def run_one(config: dict) -> dict:
    s = get_settings().model_copy(update={k: v for k, v in config.items() if k != "name"})
    toolbox = await McpToolbox.connect(
        s.repo_mcp_url or "http://localhost:8101/mcp",
        s.analysis_mcp_url or "http://localhost:8102/mcp",
        Budget(max_tool_calls=400, seconds=900),
    )
    await toolbox.import_local_repo("seeded_repo", "seeded")
    started = time.monotonic()
    model = chat_model(s)
    scan = await ScannerAgent(toolbox, model, s).scan("seeded")
    validation = await CodeValidator(toolbox, model, InMemoryFeedbackStore()).validate(
        "seeded", scan.findings
    )
    sc = score(validation.validated, load_ground_truth())
    u = toolbox.budget.usage()
    return {
        "config": config["name"],
        "seconds": round(time.monotonic() - started, 1),
        "matched": len(sc.matched),
        "false_positives": len(sc.false_positives),
        "precision": round(sc.precision, 3),
        "recall": round(sc.recall, 3),
        "f1": round(sc.f1, 3),
        "vuln_recall": round(sc.recall_for(Category.VULNERABILITY), 3),
        "input_tokens": u["input_tokens"],
        "output_tokens": u["output_tokens"],
        "cost_usd": round(token_cost(u["input_tokens"], u["output_tokens"]), 4),
        "llm_calls": u["llm_calls"],
        "complete": scan.complete and validation.complete,
        "missed": [t.id for t in sc.missed],
    }


def fix_vuln_recall(runs: list[dict]) -> None:
    """Recompute vulnerability recall from each run's missed ids (runs written before the
    Category fix recorded 0 here)."""
    vulns = {t.id for t in load_ground_truth() if t.category is Category.VULNERABILITY}
    for r in runs:
        r["vuln_recall"] = round(1 - len(vulns & set(r["missed"])) / len(vulns), 3)


def summarise(runs: list[dict]) -> list[dict]:
    fix_vuln_recall(runs)
    rows = []
    for config in CONFIGS:
        rs = [r for r in runs if r["config"] == config["name"]]
        if not rs:
            continue

        def mean(key: str, rs=rs) -> float:
            return round(statistics.mean(r[key] for r in rs), 3)

        rows.append(
            {
                "config": config["name"],
                "runs": len(rs),
                "recall": mean("recall"),
                "precision": mean("precision"),
                "f1": mean("f1"),
                "vuln_recall": mean("vuln_recall"),
                "false_positives": mean("false_positives"),
                "tokens": round(
                    statistics.mean(r["input_tokens"] + r["output_tokens"] for r in rs)
                ),
                "cost_usd": mean("cost_usd"),
                "seconds": round(mean("seconds")),
                "f1_range": f"{min(r['f1'] for r in rs):.2f}-{max(r['f1'] for r in rs):.2f}",
            }
        )
    return rows


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reps", type=int, default=2)
    parser.add_argument(
        "--resummarise", action="store_true", help="rebuild the tables from experiments.json"
    )
    args = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    configure_logging("WARNING")
    OUT.mkdir(parents=True, exist_ok=True)
    runs = []
    if args.resummarise:
        runs = json.loads((OUT / "experiments.json").read_text(encoding="utf-8"))["runs"]
        args.reps = max(r["rep"] for r in runs)
    for rep in range(0 if args.resummarise else args.reps):
        for config in CONFIGS:
            result = asyncio.run(run_one(config))
            result["rep"] = rep + 1
            runs.append(result)
            print(json.dumps(result), flush=True)
            (OUT / "experiments.json").write_text(
                json.dumps({"runs": runs}, indent=1), encoding="utf-8"
            )
    rows = summarise(runs)
    lines = [
        "# Phase 13 experiments: prompt versions and retrieval settings",
        "",
        f"Seeded repository (24 planted defects), gpt-4.1-mini, scanner then Code Validation "
        f"Agent, scored after validation; mean of {args.reps} runs per configuration.",
        "",
        "| Configuration | Recall | Precision | F1 (range) | Vuln. recall | FP | Tokens | "
        "Cost (USD) | Time (s) |",
        "|---|---|---|---|---|---|---|---|---|",
        *[
            f"| {r['config']} | {r['recall']:.0%} | {r['precision']:.0%} | {r['f1']:.2f} "
            f"({r['f1_range']}) | {r['vuln_recall']:.0%} | {r['false_positives']} | "
            f"{r['tokens']:,} | {r['cost_usd']:.3f} | {r['seconds']} |"
            for r in rows
        ],
    ]
    (OUT / "experiments.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (OUT / "experiments.json").write_text(
        json.dumps({"runs": runs, "summary": rows}, indent=1), encoding="utf-8"
    )
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
