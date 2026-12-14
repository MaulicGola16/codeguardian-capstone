"""Phase 10 checkpoint: two real pull requests through the PR gate.

    python scripts/phase10_checkpoint.py setup --repo OWNER/codeguardian-pr-demo
    docker compose up -d --build
    python scripts/phase10_checkpoint.py run --repo OWNER/codeguardian-pr-demo

setup  pushes a small clean demo app to main (with your git credentials) and opens two
       pull requests with GITHUB_TOKEN: one adds a SQL injection, one only edits the README.
run    sends each PR's pull_request event to the local Orchestrator as a signed webhook
       delivery (GitHub cannot reach localhost), waits for the scans, then reads the
       results back from GitHub: the SQL injection PR must be blocked with the finding
       listed, the documentation PR approved.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import shutil
import subprocess  # nosec B404 - runs git with fixed arguments
import sys
import tempfile
import time
import uuid
from pathlib import Path

import httpx

ORCH = "http://127.0.0.1:8000"
OUT = Path("evaluation/results/phase10")
API = "https://api.github.com"

BASE_FILES = {
    "README.md": "# CodeGuardian PR demo\n\nA tiny shop used to test the CodeGuardian AI pull "
    "request gate.\n",
    "shop/__init__.py": "",
    "shop/db.py": '''"""Database access for the demo shop."""

import sqlite3
from contextlib import closing

DB_PATH = "shop.db"


def find_product(product_id: int):
    """Return (id, name, price) for one product, or None."""
    with closing(sqlite3.connect(DB_PATH)) as conn:
        return conn.execute(
            "SELECT id, name, price FROM products WHERE id = ?", (product_id,)
        ).fetchone()
''',
}
SQLI_FUNCTION = '''

def search_products(term: str):
    """Products whose name contains the search term."""
    with closing(sqlite3.connect(DB_PATH)) as conn:
        query = f"SELECT id, name, price FROM products WHERE name LIKE '%{term}%'"
        return conn.execute(query).fetchall()
'''
DOCS_EDIT = (
    "\n## Running\n\nCreate `shop.db` with a `products` table, then import "
    "`shop.db` functions from your app.\n"
)


def env_value(name: str) -> str:
    for line in Path(".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    return ""


def git(cwd: Path, *args: str) -> str:
    exe = shutil.which("git") or "git"
    result = subprocess.run(  # noqa: S603  # nosec B603 - fixed git arguments
        [exe, *args], cwd=cwd, capture_output=True, text=True, check=True
    )
    return result.stdout.strip()


def gh(token: str) -> httpx.Client:
    return httpx.Client(
        base_url=API,
        timeout=30,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "codeguardian-checkpoint",
        },
    )


def setup(repo: str, token: str) -> None:
    work = Path(tempfile.mkdtemp(prefix="cg-pr-demo-"))
    try:
        git(work, "init", "-b", "main")
        git(work, "config", "user.name", git(Path("."), "config", "user.name"))
        git(work, "config", "user.email", git(Path("."), "config", "user.email"))
        for path, text in BASE_FILES.items():
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            (work / path).write_text(text, encoding="utf-8", newline="\n")
        git(work, "add", "-A")
        git(work, "commit", "-m", "Demo shop: clean baseline")
        git(work, "remote", "add", "origin", f"https://github.com/{repo}.git")
        git(work, "push", "-u", "origin", "main")

        git(work, "checkout", "-b", "feature/product-search")
        with (work / "shop/db.py").open("a", encoding="utf-8", newline="\n") as f:
            f.write(SQLI_FUNCTION)
        git(work, "commit", "-am", "Add product search")
        git(work, "push", "-u", "origin", "feature/product-search")

        git(work, "checkout", "main")
        git(work, "checkout", "-b", "docs/running")
        with (work / "README.md").open("a", encoding="utf-8", newline="\n") as f:
            f.write(DOCS_EDIT)
        git(work, "commit", "-am", "Document how to run the shop")
        git(work, "push", "-u", "origin", "docs/running")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    with gh(token) as client:
        for head, title in [
            ("feature/product-search", "Add product search"),
            ("docs/running", "Document how to run the shop"),
        ]:
            r = client.post(
                f"/repos/{repo}/pulls", json={"title": title, "head": head, "base": "main"}
            )
            r.raise_for_status()
            print(f"opened PR #{r.json()['number']}: {title} {r.json()['html_url']}")


def webhook_payload(pr: dict, repo_data: dict) -> dict:
    return {
        "action": "opened",
        "repository": {"full_name": repo_data["full_name"], "clone_url": repo_data["clone_url"]},
        "pull_request": {
            "number": pr["number"],
            "draft": pr.get("draft", False),
            "html_url": pr["html_url"],
            "head": {
                "sha": pr["head"]["sha"],
                "ref": pr["head"]["ref"],
                "repo": {"clone_url": pr["head"]["repo"]["clone_url"]},
            },
        },
    }


def deliver(payload: dict, secret: str) -> dict:
    body = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    r = httpx.post(
        f"{ORCH}/webhooks/github",
        content=body,
        timeout=30,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": str(uuid.uuid4()),
            "X-Hub-Signature-256": signature,
            "Content-Type": "application/json",
        },
    )
    r.raise_for_status()
    return r.json()


def wait(scan_id: str, api_token: str, timeout: float = 900) -> dict:
    headers = {"Authorization": f"Bearer {api_token}"} if api_token else {}
    start = time.time()
    while time.time() - start < timeout:
        r = httpx.get(f"{ORCH}/scans/{scan_id}", headers=headers, timeout=30)
        if r.status_code == 200 and r.json()["status"] in {
            "completed",
            "failed",
            "awaiting_review",
        }:
            return r.json()
        time.sleep(4)
    raise TimeoutError(scan_id)


def run(repo: str, token: str) -> int:
    secret, api_token = env_value("WEBHOOK_SECRET"), env_value("ORCHESTRATOR_API_TOKEN")
    OUT.mkdir(parents=True, exist_ok=True)
    lines = [f"# Phase 10 checkpoint: pull request gate on `{repo}`", ""]
    checks: dict[str, bool] = {}
    with gh(token) as client:
        repo_data = client.get(f"/repos/{repo}").json()
        prs = client.get(f"/repos/{repo}/pulls", params={"state": "open"}).json()
        by_branch = {p["head"]["ref"]: p for p in prs}
        for branch, expect in [("feature/product-search", "block"), ("docs/running", "approve")]:
            pr = by_branch[branch]
            accepted = deliver(webhook_payload(pr, repo_data), secret)
            st = wait(accepted["scan_id"], api_token)
            sha = pr["head"]["sha"]
            status = client.get(f"/repos/{repo}/commits/{sha}/status").json()
            ours = [s for s in status.get("statuses", []) if s["context"] == "CodeGuardian AI"]
            reviews = client.get(f"/repos/{repo}/pulls/{pr['number']}/reviews").json()
            last_review = reviews[-1] if reviews else {}
            decision = (st.get("decision") or {}).get("decision")
            state = ours[0]["state"] if ours else "none"
            body = last_review.get("body", "")
            lines += [
                f"## PR #{pr['number']} {pr['title']} ({branch})",
                "",
                f"- Webhook: `{accepted['status']}`, scan `{accepted['scan_id']}`, "
                f"orchestrator status **{st['status']}**",
                f"- Gate decision: **{decision}** "
                f"({'; '.join((st.get('decision') or {}).get('reasons', []))})",
                f"- GitHub commit status `CodeGuardian AI`: **{state}** "
                f"({ours[0]['description'] if ours else '-'})",
                f"- GitHub review by {last_review.get('user', {}).get('login')}: "
                f"**{last_review.get('state')}** {pr['html_url']}",
                "",
                "```",
                body[:1500],
                "```",
                "",
            ]
            if expect == "block":
                checks[f"PR #{pr['number']} (SQL injection) is blocked"] = (
                    decision == "block" and state == "failure"
                )
                checks[f"PR #{pr['number']} lists the finding with its line on GitHub"] = (
                    "shop/db.py:" in body and "Blocking findings" in body
                )
            else:
                checks[f"PR #{pr['number']} (documentation) is approved"] = (
                    decision == "approve" and state == "success"
                )
    lines += ["## Checks", "", *[f"- {'PASS' if ok else 'FAIL'}: {k}" for k, ok in checks.items()]]
    (OUT / "checkpoint.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if all(checks.values()) else 1


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["setup", "run"])
    parser.add_argument("--repo", required=True, help="OWNER/NAME of the test repository")
    args = parser.parse_args()
    token = env_value("GITHUB_TOKEN")
    if not token:
        sys.exit("Put a GITHUB_TOKEN for the test repository in .env first.")
    if args.command == "setup":
        setup(args.repo, token)
        return 0
    return run(args.repo, token)


if __name__ == "__main__":
    sys.exit(main())
