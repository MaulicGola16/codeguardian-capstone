"""Minimal GitHub REST client for the PR gate (pull requests, checks, reviews).

Authentication, in order of preference:
- GitHub App (GITHUB_APP_ID + GITHUB_PRIVATE_KEY): short-lived installation tokens per
  repository. Needed for check runs (with line annotations); reviews come from the bot.
- Tokens: reads use GITHUB_READ_TOKEN and writes GITHUB_WRITE_TOKEN, each falling back
  to GITHUB_TOKEN. GitHub does not let tokens create check runs, so the gate uses a
  commit status named "CodeGuardian AI" instead, and GitHub does not let anyone approve
  or request changes on their own pull request, so such reviews become comments.

Every outgoing text is secret-masked.
"""

from __future__ import annotations

import os
import re
import time
from typing import Any

import httpx

from common.logging import mask_secrets

API_URL = "https://api.github.com"
API_VERSION = "2022-11-28"
CHECK_NAME = "CodeGuardian AI"
MAX_DIFF_BYTES = 1_000_000
MAX_TEXT = 60_000  # GitHub caps bodies and check summaries at 65,535 characters
MAX_ANNOTATIONS_PER_CALL = 50  # GitHub's limit per check-run update

_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REVIEW_EVENTS = {"APPROVE", "REQUEST_CHANGES", "COMMENT"}
CHECK_STATUSES = {"queued", "in_progress", "completed"}
CHECK_CONCLUSIONS = {"success", "failure", "neutral", "cancelled", "timed_out", "action_required"}
ANNOTATION_LEVELS = {"notice", "warning", "failure"}
STATUS_STATES = {"pending", "success", "failure", "error"}


class GitHubError(RuntimeError):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class AppAuth:
    """GitHub App authentication: a JWT signed with the app's private key is exchanged
    for an installation token per repository (cached until shortly before it expires)."""

    def __init__(self, app_id: str, private_key: str, http: httpx.Client):
        self.app_id = app_id
        self.private_key = private_key.replace("\\n", "\n")
        self.http = http
        self._tokens: dict[str, tuple[str, float]] = {}

    def _jwt(self) -> str:
        import jwt  # PyJWT with cryptography

        now = int(time.time())
        return jwt.encode(
            {"iat": now - 60, "exp": now + 540, "iss": str(self.app_id)},
            self.private_key,
            algorithm="RS256",
        )

    def token(self, owner: str, repo: str) -> str:
        key = f"{owner}/{repo}".lower()
        cached = self._tokens.get(key)
        if cached and cached[1] - 300 > time.time():
            return cached[0]
        headers = {"Authorization": f"Bearer {self._jwt()}"}
        inst = self.http.get(f"/repos/{owner}/{repo}/installation", headers=headers)
        if inst.status_code >= 400:
            raise GitHubError(f"GitHub App is not installed on {owner}/{repo}", inst.status_code)
        resp = self.http.post(
            f"/app/installations/{inst.json()['id']}/access_tokens", headers=headers
        )
        if resp.status_code >= 400:
            raise GitHubError(f"installation token failed: {resp.status_code}", resp.status_code)
        data = resp.json()
        expires = time.time() + 3000  # GitHub tokens last an hour; refresh well before
        self._tokens[key] = (data["token"], expires)
        return data["token"]


def _check_repo(owner: str, repo: str) -> None:
    if not (_NAME_RE.match(owner) and _NAME_RE.match(repo)):
        raise GitHubError("Invalid owner or repository name")


def _clip(text: str) -> str:
    text = mask_secrets(text)
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 20] + "\n\n…(truncated)"


class GitHubClient:
    def __init__(
        self,
        read_token: str | None = None,
        write_token: str | None = None,
        base_url: str = API_URL,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        fallback = os.environ.get("GITHUB_TOKEN")
        self._read_token = read_token or os.environ.get("GITHUB_READ_TOKEN") or fallback
        self._write_token = write_token or os.environ.get("GITHUB_WRITE_TOKEN") or fallback
        self._http = httpx.Client(
            base_url=base_url,
            timeout=30,
            transport=transport,
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": "codeguardian-ai",
            },
        )
        app_id, key = os.environ.get("GITHUB_APP_ID"), os.environ.get("GITHUB_PRIVATE_KEY")
        self._app = AppAuth(app_id, key, self._http) if app_id and key else None

    @property
    def auth_mode(self) -> str:
        """'app' (check runs, bot reviews) or 'token' (commit statuses)."""
        return "app" if self._app else "token"

    def _request(
        self, method: str, url: str, *, write: bool = False, **kwargs: Any
    ) -> httpx.Response:
        if self._app:
            parts = url.split("/")  # /repos/{owner}/{repo}/...
            token = self._app.token(parts[2], parts[3])
        else:
            token = self._write_token if write else self._read_token
        if not token:
            raise GitHubError(f"No GitHub {'write' if write else 'read'} token configured")
        headers = {"Authorization": f"Bearer {token}", **kwargs.pop("headers", {})}
        resp = self._http.request(method, url, headers=headers, **kwargs)
        if resp.status_code >= 400:
            raise GitHubError(
                f"GitHub {method} {url} failed: {resp.status_code} {resp.text[:300]}",
                resp.status_code,
            )
        return resp

    # ----- reads ------------------------------------------------------------------------

    def get_pr(self, owner: str, repo: str, number: int) -> dict:
        _check_repo(owner, repo)
        data = self._request("GET", f"/repos/{owner}/{repo}/pulls/{int(number)}").json()
        return {
            "number": data["number"],
            "title": data.get("title"),
            "state": data.get("state"),
            "head_sha": data["head"]["sha"],
            "head_ref": data["head"]["ref"],
            "base_ref": data["base"]["ref"],
            "clone_url": data["head"]["repo"]["clone_url"] if data["head"].get("repo") else None,
        }

    def get_pr_files(self, owner: str, repo: str, number: int, max_files: int = 300) -> list[dict]:
        _check_repo(owner, repo)
        files: list[dict] = []
        page = 1
        while len(files) < max_files:
            batch = self._request(
                "GET",
                f"/repos/{owner}/{repo}/pulls/{int(number)}/files",
                params={"per_page": 100, "page": page},
            ).json()
            files += [
                {
                    k: f.get(k)
                    for k in ("filename", "status", "additions", "deletions", "previous_filename")
                }
                for f in batch
            ]
            if len(batch) < 100:
                break
            page += 1
        return files[:max_files]

    def get_pr_diff(self, owner: str, repo: str, number: int) -> str:
        _check_repo(owner, repo)
        resp = self._request(
            "GET",
            f"/repos/{owner}/{repo}/pulls/{int(number)}",
            headers={"Accept": "application/vnd.github.diff"},
        )
        if len(resp.content) > MAX_DIFF_BYTES:
            raise GitHubError("Diff too large; scan the changed files instead")
        return resp.text

    # ----- writes -----------------------------------------------------------------------

    def create_check_run(
        self, owner: str, repo: str, head_sha: str, details_url: str | None = None
    ) -> dict:
        _check_repo(owner, repo)
        if not _SHA_RE.match(head_sha):
            raise GitHubError("head_sha must be a full 40-character commit sha")
        body: dict[str, Any] = {
            "name": CHECK_NAME,
            "head_sha": head_sha,
            "status": "in_progress",
            "output": {
                "title": "Scanning",
                "summary": "CodeGuardian AI is scanning this pull request.",
            },
        }
        if details_url:
            body["details_url"] = details_url
        data = self._request(
            "POST", f"/repos/{owner}/{repo}/check-runs", write=True, json=body
        ).json()
        return {"id": data["id"], "status": data.get("status"), "html_url": data.get("html_url")}

    def update_check_run(
        self,
        owner: str,
        repo: str,
        check_run_id: int,
        *,
        status: str = "completed",
        conclusion: str | None = None,
        title: str = "CodeGuardian AI result",
        summary: str = "",
        annotations: list[dict] | None = None,
    ) -> dict:
        _check_repo(owner, repo)
        if status not in CHECK_STATUSES:
            raise GitHubError(f"status must be one of {sorted(CHECK_STATUSES)}")
        if status == "completed" and conclusion not in CHECK_CONCLUSIONS:
            raise GitHubError(
                f"a completed check needs a conclusion in {sorted(CHECK_CONCLUSIONS)}"
            )
        clean = [self._annotation(a) for a in (annotations or [])]
        url = f"/repos/{owner}/{repo}/check-runs/{int(check_run_id)}"
        output = {"title": title[:200], "summary": _clip(summary or title)}
        # GitHub accepts 50 annotations per call and appends across calls.
        chunks = [
            clean[i : i + MAX_ANNOTATIONS_PER_CALL]
            for i in range(0, len(clean), MAX_ANNOTATIONS_PER_CALL)
        ] or [[]]
        for chunk in chunks[1:]:
            self._request(
                "PATCH", url, write=True, json={"output": {**output, "annotations": chunk}}
            )
        body: dict[str, Any] = {"status": status, "output": {**output, "annotations": chunks[0]}}
        if conclusion:
            body["conclusion"] = conclusion
        data = self._request("PATCH", url, write=True, json=body).json()
        return {
            "id": data["id"],
            "status": data.get("status"),
            "conclusion": data.get("conclusion"),
            "annotations": len(clean),
        }

    @staticmethod
    def _annotation(a: dict) -> dict:
        level = a.get("annotation_level", "warning")
        if level not in ANNOTATION_LEVELS:
            raise GitHubError(f"annotation_level must be one of {sorted(ANNOTATION_LEVELS)}")
        start = int(a["start_line"])
        return {
            "path": str(a["path"]),
            "start_line": start,
            "end_line": int(a.get("end_line", start)),
            "annotation_level": level,
            "message": _clip(str(a["message"]))[:64000],
            "title": str(a.get("title", ""))[:255],
        }

    def submit_review(
        self,
        owner: str,
        repo: str,
        number: int,
        event: str,
        body: str,
        commit_id: str | None = None,
    ) -> dict:
        _check_repo(owner, repo)
        if event not in REVIEW_EVENTS:
            raise GitHubError(f"event must be one of {sorted(REVIEW_EVENTS)}")
        payload: dict[str, Any] = {"event": event, "body": _clip(body)}
        if commit_id:
            payload["commit_id"] = commit_id
        url = f"/repos/{owner}/{repo}/pulls/{int(number)}/reviews"
        try:
            data = self._request("POST", url, write=True, json=payload).json()
        except GitHubError as exc:
            # GitHub refuses APPROVE / REQUEST_CHANGES on your own pull request (422).
            if exc.status != 422 or event == "COMMENT" or "own pull request" not in str(exc):
                raise
            payload["event"] = "COMMENT"
            payload["body"] = _clip(
                f"**CodeGuardian AI: {event.replace('_', ' ').lower()}** "
                f"(posted as a comment: GitHub does not allow this review "
                f"on your own pull request)\n\n{body}"
            )
            data = self._request("POST", url, write=True, json=payload).json()
        return {
            "id": data["id"],
            "state": data.get("state"),
            "html_url": data.get("html_url"),
            "event": payload["event"],
        }

    def create_commit_status(
        self,
        owner: str,
        repo: str,
        sha: str,
        state: str,
        description: str,
        target_url: str | None = None,
    ) -> dict:
        """Commit status 'CodeGuardian AI' (used when check runs are not available)."""
        _check_repo(owner, repo)
        if not _SHA_RE.match(sha):
            raise GitHubError("sha must be a full 40-character commit sha")
        if state not in STATUS_STATES:
            raise GitHubError(f"state must be one of {sorted(STATUS_STATES)}")
        body: dict[str, Any] = {
            "state": state,
            "context": CHECK_NAME,
            "description": mask_secrets(description)[:140],
        }
        if target_url and target_url.startswith("https://"):
            body["target_url"] = target_url
        data = self._request(
            "POST", f"/repos/{owner}/{repo}/statuses/{sha}", write=True, json=body
        ).json()
        return {"id": data["id"], "state": data.get("state"), "context": data.get("context")}

    def post_comment(self, owner: str, repo: str, number: int, body: str) -> dict:
        _check_repo(owner, repo)
        data = self._request(
            "POST",
            f"/repos/{owner}/{repo}/issues/{int(number)}/comments",
            write=True,
            json={"body": _clip(body)},
        ).json()
        return {"id": data["id"], "html_url": data.get("html_url")}
