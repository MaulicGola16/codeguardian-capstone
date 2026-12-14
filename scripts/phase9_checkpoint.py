"""Phase 9 checkpoint: agents as separate services, connected with A2A only.

1. With every service running in Docker Compose, one POST /scans to the Orchestrator
   travels Orchestrator -> Scanner -> Validator -> Report -> Report Validator over A2A.
   The run's trace and every service's logs carry the same correlation id (scan id).
2. Failure handling: stop report-validator-agent, scan again, and confirm the Orchestrator
   retries the call once and then fails closed (PR mode: block). Then start it again.

    docker compose up -d --build
    python scripts/phase9_checkpoint.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404 - runs the docker CLI with fixed arguments
import sys
import time
from collections import Counter
from pathlib import Path

import httpx

BASE = os.environ.get("ORCHESTRATOR_URL", "http://127.0.0.1:8000")
OUT = Path("evaluation/results/phase9")
AGENT_SERVICES = [
    "scanner-agent",
    "validator-agent",
    "report-agent",
    "report-validator-agent",
    "pr-gate-agent",
]


def docker(*args: str) -> str:
    exe = shutil.which("docker") or "docker"
    cmd = [exe, "compose", *args]  # fixed arguments chosen by this script
    result = subprocess.run(  # noqa: S603  # nosec B603 - fixed docker compose arguments
        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=True
    )
    return result.stdout


def wait(client: httpx.Client, scan_id: str, timeout: float = 900) -> dict:
    start = time.time()
    while time.time() - start < timeout:
        st = client.get(f"/scans/{scan_id}").json()
        if st["status"] in {"completed", "failed", "awaiting_review"}:
            return st
        time.sleep(3)
    raise TimeoutError(scan_id)


def service_logs(scan_id: str) -> list[dict]:
    """JSON log lines from every service that mention this scan id."""
    out = []
    for line in docker(
        "logs",
        "--no-color",
        "--no-log-prefix",
        "--timestamps=false",
        *AGENT_SERVICES,
        "orchestrator",
    ).splitlines():
        if scan_id not in line:
            continue
        try:
            out.append(json.loads(line[line.index("{") :]))
        except ValueError:
            continue
    return out


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    token = os.environ.get("ORCHESTRATOR_API_TOKEN") or _env_value("ORCHESTRATOR_API_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    OUT.mkdir(parents=True, exist_ok=True)
    lines = ["# Phase 9 checkpoint: A2A between separate services", ""]
    checks: dict[str, bool] = {}
    ps = docker("ps", "--format", "{{.Service}} {{.State}}")
    lines += ["Services: " + ", ".join(sorted(ps.split("\n")[:-1])), ""]

    with httpx.Client(base_url=BASE, headers=headers, timeout=30) as client:
        # 1. one scan through every agent
        r = client.post("/scans", json={"local": "seeded_repo", "repo_id": "seeded-a2a"})
        r.raise_for_status()
        scan_id = r.json()["scan_id"]
        st = wait(client, scan_id)
        hops = st.get("trace", [])
        logs = service_logs(scan_id)
        by_agent = Counter(
            rec.get("agent") for rec in logs if rec.get("message") == "a2a task completed"
        )
        lines += [
            "## 1. One scan request across all agents (A2A only)",
            "",
            f"`POST /scans` → `{scan_id}`: status **{st['status']}**, "
            f"{(st.get('summary') or {}).get('total')} findings, report {st['report_status']}.",
            "",
            "Orchestrator trace (every hop is an A2A task):",
            "",
            "| # | Agent | Skill | A2A task id | ms | attempts |",
            "|---|---|---|---|---|---|",
            *[
                f"| {i} | {h['agent']} | {h['skill']} | `{h.get('task_id')}` | {h['ms']} | "
                f"{h.get('attempts', 1)} |"
                for i, h in enumerate(hops, 1)
            ],
            "",
            f"Log lines with correlation id `{scan_id}` across services: {len(logs)}; "
            f"completed A2A tasks seen in agent logs: {dict(by_agent)}.",
            "",
        ]
        (OUT / "trace.json").write_text(
            json.dumps({"scan_id": scan_id, "trace": hops, "logs": logs}, indent=1),
            encoding="utf-8",
        )
        order = [h["agent"] for h in hops]
        checks["scan completes"] = st["status"] == "completed"
        checks["all hops are A2A calls"] = bool(hops) and all(h.get("via") == "a2a" for h in hops)
        checks["path Orchestrator -> Scanner -> Validator -> Report -> Report Validator"] = order[
            :1
        ] == ["scanner-agent"] and order[-3:] == [
            "validator-agent",
            "report-agent",
            "report-validator-agent",
        ]
        checks["every agent logged its tasks with the same correlation id"] = all(
            by_agent.get(a, 0) >= 1 for a in AGENT_SERVICES[:4]
        ) and sum(by_agent.values()) == len(hops)

        # 2. failure handling
        docker("stop", "report-validator-agent")
        try:
            r = client.post(
                "/scans",
                json={
                    "local": "seeded_repo",
                    "repo_id": "seeded-a2a-down",
                    "mode": "pr",
                    "files": ["shop/db.py"],
                },
            )
            down_id = r.json()["scan_id"]
            down = wait(client, down_id)
        finally:
            docker("start", "report-validator-agent")
        retry_logs = [
            rec for rec in service_logs(down_id) if rec.get("message") == "a2a call failed"
        ]
        lines += [
            "## 2. report-validator-agent stopped",
            "",
            f"`{down_id}`: status **{down['status']}**, decision "
            f"**{(down.get('decision') or {}).get('decision')}**.",
            "",
            *[
                f"- attempt {rec.get('attempt')}: {rec.get('agent')}.{rec.get('skill')} → "
                f"{rec.get('error')}"
                for rec in retry_logs
            ],
            "",
            "Errors: " + "; ".join(down.get("errors", [])[-2:]),
            "",
        ]
        checks["agent down: call retried once"] = len(retry_logs) == 2
        checks["agent down: workflow fails closed (block)"] = (
            down["status"] == "failed" and (down.get("decision") or {}).get("decision") == "block"
        )

    lines += ["## Checks", "", *[f"- {'PASS' if ok else 'FAIL'}: {k}" for k, ok in checks.items()]]
    (OUT / "checkpoint.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if all(checks.values()) else 1


def _env_value(name: str) -> str | None:
    env = Path(".env")
    if not env.exists():
        return None
    for line in env.read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip() or None
    return None


if __name__ == "__main__":
    sys.exit(main())
