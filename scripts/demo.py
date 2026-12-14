"""Phase 14 demo helper: fewer commands to type live (see docs/demo-script.md).

    python scripts/demo.py scan     [--repo-id demo-seeded] [--files F ...] [--url URL] [--no-open]
    python scripts/demo.py suppress --repo-id demo-seeded --finding ID --reason "..." [--user NAME]
    python scripts/demo.py trace    SCAN_ID [--url URL]

scan      starts a full scan of evaluation/seeded_repo through the Orchestrator API (Docker
          Compose, which allows local sources), waits, saves the report as JSON and HTML
          in demo-out/ and opens the HTML; prints the summary and the A2A trace.
suppress  records a false-positive decision for one finding through the feedback API's
          own code (in-process, same validation) in the memory the Orchestrator uses
          (Cosmos DB when COSMOS_ENDPOINT is set); the next scan lists it as suppressed.
trace     prints the agent hops of a scan (one correlation id across every A2A call).

The API token is read from ORCHESTRATOR_API_TOKEN (environment or .env); it is never
printed.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import time
import webbrowser
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

OUT = Path("demo-out")


def env_value(name: str) -> str:
    if os.environ.get(name):
        return os.environ[name]
    env = Path(".env")
    if env.is_file():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith(f"{name}="):
                return line.split("=", 1)[1].strip()
    return ""


def client(url: str) -> httpx.Client:
    token = env_value("ORCHESTRATOR_API_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.Client(base_url=url.rstrip("/"), headers=headers, timeout=60)


def print_trace(status: dict) -> None:
    print(f"\nA2A trace, correlation id {status['scan_id']}:")
    print(f"  {'agent':24} {'skill':18} {'via':6} {'ms':>8} {'tokens':>8}")
    for h in status.get("trace", []):
        u = h.get("usage") or {}
        tokens = int(u.get("input_tokens", 0)) + int(u.get("output_tokens", 0))
        print(
            f"  {h.get('agent', ''):24} {h.get('skill', ''):18} {h.get('via', ''):6} "
            f"{h.get('ms', ''):>8} {tokens:>8}"
        )
    u = status.get("usage") or {}
    print(
        f"  total: {u.get('input_tokens', 0) + u.get('output_tokens', 0):,} tokens, "
        f"{u.get('llm_calls', 0)} LLM calls, {u.get('tool_calls', 0)} tool calls"
    )


def cmd_scan(a: argparse.Namespace) -> int:
    from common.report_html import render_html

    with client(a.url) as c:
        body = {"local": "seeded_repo", "repo_id": a.repo_id}
        if a.files:
            body["files"] = a.files
        r = c.post("/scans", json=body)
        r.raise_for_status()
        scan_id = r.json()["scan_id"]
        print(f"scan {scan_id} started; waiting", end="", flush=True)
        started = time.monotonic()
        while True:
            r = c.get(f"/scans/{scan_id}")
            if r.status_code == 404 and time.monotonic() - started < 60:
                time.sleep(2)  # not checkpointed yet: the run has only just started
                continue
            r.raise_for_status()
            st = r.json()
            if st["status"] in ("completed", "failed", "awaiting_review"):
                break
            print(".", end="", flush=True)
            time.sleep(5)
        print(f" {st['status']} after {time.monotonic() - started:.0f} s")
        if st["status"] == "failed":
            print("errors:", "; ".join(st.get("errors", [])[-3:]))
            return 1
        report = c.get(f"/scans/{scan_id}/report").json()
    OUT.mkdir(exist_ok=True)
    (OUT / f"{scan_id}.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    html_path = OUT / f"{scan_id}.html"
    html_path.write_text(render_html(report), encoding="utf-8")
    s = report["summary"]
    print(
        f"\n{s['total']} findings ({s['blocking']} blocking kind); new {s['new']}, existing "
        f"{s['existing']}, fixed {s['fixed']}, suppressed {s['suppressed']}"
    )
    for f in report["findings"][:8]:
        print(f"  {f['id']:22} {f['severity']:8} {f['file_path']}:{f['start_line']}  {f['title']}")
    for f in report.get("suppressed", []):
        print(f"  suppressed: {f['id']:22} {f['file_path']}:{f['start_line']}  {f['title']}")
    print_trace(st)
    print(f"\nreport: {html_path.resolve()}")
    if not a.no_open:
        webbrowser.open(html_path.resolve().as_uri())
    return 0


def cmd_suppress(a: argparse.Namespace) -> int:
    from fastapi.testclient import TestClient

    from services.feedback_api.app import create_app

    token = secrets.token_urlsafe(16)  # in-process only: the API is never exposed
    with TestClient(create_app(token=token)) as c:
        r = c.post(
            "/feedback",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "repo": a.repo_id,
                "decision": "false_positive",
                "finding_id": a.finding,
                "user": a.user,
                "reason": a.reason,
            },
        )
    if r.status_code != 201:
        print(f"feedback refused ({r.status_code}): {r.text[:300]}")
        return 1
    e = r.json()
    print(
        f"recorded: {e['decision']} by {e['user']} at {e.get('created_at', '')} for "
        f"fingerprint {e.get('fingerprint')}; the next scan of {a.repo_id} suppresses it"
    )
    return 0


def cmd_trace(a: argparse.Namespace) -> int:
    with client(a.url) as c:
        st = c.get(f"/scans/{a.scan_id}")
    if st.status_code != 200:
        print(f"{st.status_code}: {st.text[:200]}")
        return 1
    print_trace(st.json())
    return 0


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--repo-id", default="demo-seeded")
    s.add_argument("--url", default="http://127.0.0.1:8000")
    s.add_argument("--no-open", action="store_true")
    s.add_argument("--files", nargs="*", help="scan only these files (quicker re-scan)")
    f = sub.add_parser("suppress")
    f.add_argument("--repo-id", default="demo-seeded")
    f.add_argument("--finding", required=True)
    f.add_argument("--reason", required=True)
    f.add_argument("--user", default="demo-reviewer")
    t = sub.add_parser("trace")
    t.add_argument("scan_id")
    t.add_argument("--url", default="http://127.0.0.1:8000")
    a = p.parse_args()
    return {"scan": cmd_scan, "suppress": cmd_suppress, "trace": cmd_trace}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
