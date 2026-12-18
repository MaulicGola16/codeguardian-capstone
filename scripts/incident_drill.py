"""Incident drill (project document v1.1, section 7.11): inject a fault, watch the alert.

    python scripts/incident_drill.py --scenario all          # or 1 2 3 4
    python scripts/incident_drill.py --scenario all --ssh azureuser@<vm-dns> --orchestrator https://<vm-dns>

Without --ssh, run it on the machine where the stack runs (Docker Compose with the
monitoring file). With --ssh, the docker compose commands run on the Azure VM with the
same settings as infra/vm/start.sh (infra/vm/env.sh), and Prometheus is reached through
an SSH tunnel the script opens itself (VM port 9090 -> local 19090). Each
scenario: (1) inject the fault, (2) drive traffic, (3) wait until Prometheus reports the
expected alert as firing and time it, (4) recover, (5) confirm the alert resolves.
Results go to evaluation/results/drill/drill-report.md. Scenarios 1, 2 and 4 run real
scans (a few cents of LLM tokens); 3 sends forged webhooks only.

    1  stop analysis-mcp                     -> ServiceDown, scans fail (TOOL_*)
    2  wrong Azure OpenAI deployment name     -> LLMErrors, CONFIG_ERROR in scans
    3  10 webhooks with a wrong signature     -> WebhookBadSignatures, no scan started
    4  scan time budget 15 s, PR-mode scans   -> ScansFailing, GateFailClosedSpike

The API token is read from ORCHESTRATOR_API_TOKEN (environment or .env) and never printed.
"""

# ruff: noqa: E501  (report lines and messages read better unwrapped)
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import shlex
import shutil
import subprocess  # nosec B404 - runs docker compose with fixed arguments
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

OUT = Path("evaluation/results/drill")
COMPOSE = ["-f", "docker-compose.yml", "-f", "docker-compose.monitoring.yml"]
# Keep the ELK logging overrides when that stack runs, so recreated containers stay in Kibana.
if Path("docker-compose.elk.yml").exists():
    COMPOSE += ["-f", "docker-compose.elk.yml"]


def env_value(name: str) -> str:
    if os.environ.get(name):
        return os.environ[name]
    env = Path(".env")
    if env.is_file():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith(f"{name}="):
                return line.split("=", 1)[1].strip()
    return ""


def now() -> str:
    return datetime.now(UTC).strftime("%H:%M:%S")


SSH_HOST: str | None = None  # set by --ssh: run compose on the VM
VM_DIR = "codeguardian-capstone"
TUNNEL_PORT = 19090


def ssh_base() -> list[str]:
    return [
        shutil.which("ssh") or "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",  # first contact by DNS name
        str(SSH_HOST),
    ]


def compose(*args: str, env: dict | None = None) -> None:
    """Run docker compose; `up` never builds and waits until the services are healthy
    (a service started too early fails its dependants' depends_on check)."""
    if args and args[0] == "up":
        args = ("up", "--no-build", "--wait", *args[1:])
    try:
        _compose(*args, env=env)
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or b"").decode(errors="replace").strip().splitlines()[-5:]
        print("    docker compose failed: " + " | ".join(err))
        raise


def _compose(*args: str, env: dict | None = None) -> None:
    if SSH_HOST:
        overrides = " ".join(f"{k}={shlex.quote(v)}" for k, v in (env or {}).items())
        remote = (
            f"cd {VM_DIR} && . infra/vm/env.sh && "
            f"env {overrides} $DC {' '.join(shlex.quote(a) for a in args)}"
        )
        subprocess.run(ssh_base() + [remote], check=True, capture_output=True)  # noqa: S603  # nosec B603
        return
    exe = shutil.which("docker") or "docker"
    subprocess.run(  # noqa: S603  # nosec B603 - fixed docker compose arguments
        [exe, "compose", *COMPOSE, *args],
        check=True,
        capture_output=True,
        env={**os.environ, **(env or {})},
    )


def open_tunnel() -> subprocess.Popen:
    """Forward the VM's Prometheus (127.0.0.1:9090 there) to localhost:TUNNEL_PORT."""
    proc = subprocess.Popen(  # noqa: S603  # nosec B603 - fixed ssh arguments
        ssh_base()[:-1] + ["-N", "-L", f"{TUNNEL_PORT}:127.0.0.1:9090", str(SSH_HOST)]
    )
    for _ in range(30):
        try:
            if httpx.get(f"http://127.0.0.1:{TUNNEL_PORT}/-/ready", timeout=2).status_code == 200:
                return proc
        except httpx.HTTPError:
            pass
        time.sleep(1)
    proc.terminate()
    raise SystemExit("could not reach Prometheus through the SSH tunnel")


class Drill:
    def __init__(self, orch: str, prom: str):
        token = env_value("ORCHESTRATOR_API_TOKEN")
        self.api = httpx.Client(
            base_url=orch.rstrip("/"),
            headers={"Authorization": f"Bearer {token}"} if token else {},
            timeout=60,
        )
        self.prom = httpx.Client(base_url=prom.rstrip("/"), timeout=30)
        self.rows: list[dict] = []

    # ---------------------------------------------------------------- helpers
    def scan(self, files: list[str] | None = None, mode: str = "full") -> str | None:
        body = {"local": "seeded_repo", "repo_id": "drill-seeded", "mode": mode}
        if files:
            body["files"] = files
        r = self.api.post("/scans", json=body)
        if r.status_code != 202:
            print(f"    scan not started: {r.status_code} {r.text[:120]}")
            return None
        return r.json()["scan_id"]

    def wait_healthy(self, timeout: float = 180) -> None:
        """After a container was recreated: wait until the orchestrator answers again."""
        started = time.monotonic()
        while time.monotonic() - started < timeout:
            try:
                if self.api.get("/health").status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(3)
        print("    orchestrator did not come back in time")

    def wait_scan(self, scan_id: str, timeout: float = 600) -> dict:
        started = time.monotonic()
        while time.monotonic() - started < timeout:
            try:
                st = self.api.get(f"/scans/{scan_id}").json()
            except (httpx.HTTPError, ValueError):
                st = {}
            if st.get("status") in ("completed", "failed", "awaiting_review"):
                return st
            time.sleep(5)
        return {"status": "still running"}

    def firing(self, alert: str) -> dict | None:
        data = self.prom.get("/api/v1/alerts").json()["data"]["alerts"]
        hits = [a for a in data if a["labels"].get("alertname") == alert and a["state"] == "firing"]
        return hits[0] if hits else None

    def wait_alert(self, alert: str, since: float, timeout: float = 600) -> float | None:
        print(f"    waiting for alert {alert} ...", end="", flush=True)
        while time.monotonic() - since < timeout:
            if self.firing(alert):
                secs = time.monotonic() - since
                print(f" firing after {secs:.0f} s")
                return secs
            print(".", end="", flush=True)
            time.sleep(10)
        print(" not firing (timeout)")
        return None

    def wait_resolved(self, alert: str, timeout: float = 900) -> float | None:
        started = time.monotonic()
        while time.monotonic() - started < timeout:
            if not self.firing(alert):
                return time.monotonic() - started
            time.sleep(15)
        return None

    def record(self, n, fault, alert, detect, resolved, evidence, recovery):
        self.rows.append(
            {
                "n": n,
                "fault": fault,
                "alert": alert,
                "injected_at": evidence.pop("at"),
                "detect_s": detect,
                "resolve_s": resolved,
                "evidence": evidence,
                "recovery": recovery,
            }
        )

    # -------------------------------------------------------------- scenarios
    def s1_stop_analysis_mcp(self):
        print("[1] stop analysis-mcp")
        at, t0 = now(), time.monotonic()
        compose("stop", "analysis-mcp")
        sid = self.scan()
        st = self.wait_scan(sid) if sid else {}
        detect = self.wait_alert("ServiceDown", t0)
        compose("up", "-d", "analysis-mcp")
        print("    recovered: analysis-mcp started")
        resolved = self.wait_resolved("ServiceDown")
        self.record(
            1,
            "Stop the analysis-mcp container",
            "ServiceDown",
            detect,
            resolved,
            {
                "at": at,
                "scan": sid,
                "scan_status": st.get("status"),
                "errors": (st.get("errors") or [])[-1:],
            },
            "`docker compose start analysis-mcp`; re-run affected checks",
        )

    def s2_wrong_deployment(self):
        print("[2] wrong Azure OpenAI deployment name in the scanner agent")
        at, t0 = now(), time.monotonic()
        compose(
            "up", "-d", "scanner-agent", env={"CHAT_DEPLOYMENT": "deployment-that-does-not-exist"}
        )
        time.sleep(10)
        statuses = []
        # Each scan fails on its first model call; LLMErrors needs more than 3 in 10 minutes.
        for _ in range(5):
            sid = self.scan(files=["shop/db.py"])
            if sid:
                st = self.wait_scan(sid)
                statuses.append(
                    {
                        "scan": sid,
                        "status": st.get("status"),
                        "errors": (st.get("errors") or [])[-1:],
                    }
                )
        detect = self.wait_alert("LLMErrors", t0)
        compose("up", "-d", "scanner-agent")
        print("    recovered: scanner-agent recreated with the right deployment")
        resolved = self.wait_resolved("LLMErrors")
        self.record(
            2,
            "Wrong Azure OpenAI deployment name in one agent",
            "LLMErrors",
            detect,
            resolved,
            {"at": at, "scans": statuses},
            "Correct `CHAT_DEPLOYMENT`; `docker compose up -d scanner-agent`",
        )

    def s3_bad_signatures(self):
        print("[3] 10 webhooks with a wrong signature")
        at, t0 = now(), time.monotonic()
        body = json.dumps({"action": "opened"}).encode()
        wrong = "sha256=" + hmac.new(b"not-the-secret", body, hashlib.sha256).hexdigest()
        codes = []
        for i in range(10):
            r = self.api.post(
                "/webhooks/github",
                content=body,
                headers={
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": f"drill-{int(t0)}-{i}",
                    "X-Hub-Signature-256": wrong,
                    "Content-Type": "application/json",
                },
            )
            codes.append(r.status_code)
        print(f"    responses: {sorted(set(codes))}")
        detect = self.wait_alert("WebhookBadSignatures", t0)
        resolved = self.wait_resolved("WebhookBadSignatures", timeout=1200)
        self.record(
            3,
            "Send 10 webhooks with a wrong signature",
            "WebhookBadSignatures",
            detect,
            resolved,
            {"at": at, "responses": sorted(set(codes))},
            "None needed: requests rejected (401); no scan started",
        )

    def s4_scan_timeout(self):
        print("[4] scan time budget lowered to 15 s; PR-mode scans")
        at, t0 = now(), time.monotonic()
        compose("up", "-d", "orchestrator", env={"SCAN_TIMEOUT_SECONDS": "15"})
        self.wait_healthy()
        statuses = []
        for _ in range(4):
            sid = self.scan(files=["shop/db.py"], mode="pr")
            if sid:
                st = self.wait_scan(sid, timeout=180)
                statuses.append(
                    {
                        "scan": sid,
                        "status": st.get("status"),
                        "decision": (st.get("decision") or {}).get("decision"),
                    }
                )
        detect = self.wait_alert("ScansFailing", t0)
        fail_closed = self.wait_alert("GateFailClosedSpike", t0, timeout=120)
        gate_s = f"{fail_closed:.0f} s" if fail_closed is not None else "did not fire"
        compose("up", "-d", "orchestrator")
        self.wait_healthy()
        print("    recovered: orchestrator recreated with the normal time budget")
        self.record(
            4,
            "Lower the per-scan time budget so scans time out",
            "ScansFailing, GateFailClosedSpike",
            detect,
            None,
            {"at": at, "scans": statuses, "gate_fail_closed_alert_after": gate_s},
            "Restore `SCAN_TIMEOUT_SECONDS`; `docker compose up -d orchestrator`",
        )

    def report(self) -> Path:
        OUT.mkdir(parents=True, exist_ok=True)
        lines = [
            "# Incident drill report",
            "",
            f"Run {datetime.now(UTC).strftime('%Y-%m-%d %H:%M')} UTC against `{self.api.base_url}`"
            + (" (the Azure VM, faults injected over SSH). " if SSH_HOST else ". ")
            + "Detection time: from injecting the fault to Prometheus reporting the alert as firing "
            "(rule evaluation every 15 s plus each rule's `for` window). Target: 5 minutes or less (SLO, 7.8).",
            "",
            "| # | Fault | Alert | Injected (UTC) | Detected after | Resolved after | Recovery |",
            "|---|---|---|---|---|---|---|",
        ]
        for r in self.rows:
            d = f"{r['detect_s']:.0f} s" if r["detect_s"] is not None else "did not fire"
            rs = f"{r['resolve_s']:.0f} s" if r["resolve_s"] is not None else "-"
            lines.append(
                f"| {r['n']} | {r['fault']} | {r['alert']} | {r['injected_at']} | {d} | {rs} | {r['recovery']} |"
            )
        lines += ["", "## Evidence", ""]
        for r in self.rows:
            lines.append(f"- **{r['n']}.** `{json.dumps(r['evidence'])[:600]}`")
        lines += [
            "",
            "Attach: the alert (UI → Alerts, or Alertmanager), the Grafana panel (dashboard 1 or 5) and "
            "the trace of an affected scan (dashboard 5, search by scan id).",
        ]
        path = OUT / "drill-report.md"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser()
    p.add_argument("--scenario", nargs="+", default=["all"])
    p.add_argument("--orchestrator", default="http://127.0.0.1:8000")
    p.add_argument("--prometheus", default="http://127.0.0.1:9090")
    p.add_argument("--ssh", help="user@host of the VM: inject faults there over SSH")
    a = p.parse_args()
    global SSH_HOST
    tunnel = None
    if a.ssh:
        SSH_HOST = a.ssh
        tunnel = open_tunnel()
        a.prometheus = f"http://127.0.0.1:{TUNNEL_PORT}"
    d = Drill(a.orchestrator, a.prometheus)
    chosen = {"1", "2", "3", "4"} if "all" in a.scenario else set(a.scenario)
    for n, fn in (
        ("1", d.s1_stop_analysis_mcp),
        ("2", d.s2_wrong_deployment),
        ("3", d.s3_bad_signatures),
        ("4", d.s4_scan_timeout),
    ):
        if n in chosen:
            try:
                fn()
            except Exception as exc:  # noqa: BLE001 - report the others anyway
                print(f"    scenario {n} aborted: {type(exc).__name__}: {str(exc)[:200]}")
    print(f"report: {d.report()}")
    if tunnel:
        tunnel.terminate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
