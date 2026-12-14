"""Phase 8 checkpoint: the LangGraph orchestrator through its API.

1. Full scan: one POST /scans runs the whole graph to a stored report.
2. Broken report (fault injection): the graph loops back to build_report once, then
   fails safely (no report published, run recorded as failed).
3. PR mode: a blocking finding pauses the run at human_review; POST /scans/{id}/review
   with an override resumes it and the approval is recorded.

    docker compose up -d
    python scripts/phase8_checkpoint.py

Runs the real API (FastAPI app with its lifespan: Azure OpenAI, MCP servers, Cosmos DB
memory and the SQLite checkpointer) in-process.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

OUT = Path("evaluation/results/phase8")
TOKEN = secrets.token_urlsafe(16)
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def wait(client: TestClient, scan_id: str, until: set[str], timeout: float = 900) -> dict:
    start = time.time()
    while time.time() - start < timeout:
        st = client.get(f"/scans/{scan_id}", headers=AUTH).json()
        if st["status"] in until:
            return st
        time.sleep(3)
    raise TimeoutError(f"{scan_id} did not reach {until}")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    os.environ["ORCHESTRATOR_ALLOW_LOCAL"] = "1"
    os.environ["ORCHESTRATOR_ALLOW_FAULTS"] = "1"
    from services.orchestrator.api import create_app

    OUT.mkdir(parents=True, exist_ok=True)
    tag = uuid.uuid4().hex[:6]
    lines = ["# Phase 8 checkpoint: LangGraph orchestrator via the API", ""]
    checks: dict[str, bool] = {}

    with TestClient(create_app(token=TOKEN)) as client:
        # 1. full scan
        t0 = time.time()
        r = client.post(
            "/scans", headers=AUTH, json={"local": "seeded_repo", "repo_id": f"seeded-{tag}"}
        )
        full_id = r.json()["scan_id"]
        full = wait(client, full_id, {"completed", "failed"})
        report = client.get(f"/scans/{full_id}/report", headers=AUTH)
        s = full.get("summary") or {}
        lines += [
            "## 1. Full scan from one API call",
            "",
            f"`POST /scans` → {r.status_code} `{full_id}`; status **{full['status']}** after "
            f"{time.time() - t0:.0f} s; {full['parallel_groups']} parallel scan branches "
            f"reviewed {full['files_reviewed']} files; validation {full['validation']}; "
            f"report {full['report_status']} on attempt {full['retry_count'] + 1}; "
            f"{s.get('total')} findings ({s.get('blocking')} blocking); stored at "
            f"`{full.get('report_uri')}`.",
            "",
        ]
        checks["full scan completes and stores a report"] = (
            full["status"] == "completed" and report.status_code == 200
        )
        checks["scan fans out over parallel branches"] = full["parallel_groups"] > 1
        if report.status_code == 200:
            (OUT / "report_full.json").write_text(
                json.dumps(report.json(), indent=1), encoding="utf-8"
            )

        # 2. broken report
        r = client.post(
            "/scans",
            headers=AUTH,
            json={
                "local": "seeded_repo",
                "repo_id": f"seeded-{tag}-fault",
                "files": ["shop/db.py", "shop/settings.py"],
                "fault": "corrupt_report",
            },
        )
        bad_id = r.json()["scan_id"]
        bad = wait(client, bad_id, {"completed", "failed"})
        no_report = client.get(f"/scans/{bad_id}/report", headers=AUTH).status_code == 404
        lines += [
            "## 2. Deliberately broken report",
            "",
            f"`{bad_id}`: status **{bad['status']}**, report rebuilt {bad['retry_count']} "
            f"time(s), published report: {'none' if no_report else 'YES'}.",
            "",
            "Defects found in the last attempt:",
            "",
            *[
                f"- `{d['check']}` {d.get('finding_id') or ''}: {d['message']}"
                for d in bad["report_defects"]
            ],
            "",
            "Errors: " + "; ".join(bad["errors"][-2:]),
            "",
        ]
        checks["broken report loops back once"] = bad["retry_count"] == 1
        checks["then fails safely without publishing"] = bad["status"] == "failed" and no_report

        # 3. PR mode with human review
        r = client.post(
            "/scans",
            headers=AUTH,
            json={
                "local": "seeded_repo",
                "repo_id": f"seeded-{tag}-pr",
                "mode": "pr",
                "files": ["shop/db.py"],
            },
        )
        pr_id = r.json()["scan_id"]
        paused = wait(client, pr_id, {"awaiting_review", "completed", "failed"})
        review = client.post(
            f"/scans/{pr_id}/review",
            headers=AUTH,
            json={
                "action": "override",
                "reviewer": "lead@example.com",
                "reason": "accepted for the demo; fix tracked in a follow-up",
            },
        )
        done = wait(client, pr_id, {"completed", "failed"}) if review.status_code == 202 else paused
        final = client.get(f"/scans/{pr_id}/report", headers=AUTH)
        decision = (final.json() if final.status_code == 200 else {}).get("decision", {})
        lines += [
            "## 3. PR mode: pause for human review, resume with an override",
            "",
            f"`{pr_id}`: paused with status **{paused['status']}** (next: {paused['next']}); "
            f"gate said **{paused['decision']['decision'] if paused.get('decision') else '-'}** "
            f"({'; '.join((paused.get('decision') or {}).get('reasons', []))}).",
            "",
            f"`POST /scans/{pr_id}/review` → {review.status_code}; final status "
            f"**{done['status']}**, decision **{decision.get('decision')}**, override by "
            f"{(decision.get('override') or {}).get('reviewer')}.",
            "",
        ]
        if final.status_code == 200:
            (OUT / "report_pr.json").write_text(
                json.dumps(final.json(), indent=1), encoding="utf-8"
            )
        checks["PR scan pauses at human_review"] = paused["status"] == "awaiting_review"
        checks["review resumes the run and records the override"] = (
            done["status"] == "completed"
            and decision.get("decision") == "approve"
            and bool(decision.get("override"))
        )

    lines += ["## Checks", "", *[f"- {'PASS' if ok else 'FAIL'}: {k}" for k, ok in checks.items()]]
    (OUT / "checkpoint.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
