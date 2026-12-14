import json

import httpx
import pytest

from mcp_servers.github_mcp.client import GitHubClient, GitHubError

SHA = "a" * 40


class FakeGitHub:
    """Records requests and answers like the GitHub REST API would."""

    def __init__(self):
        self.calls = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.calls.append(
            (request.method, request.url.path, request.headers["Authorization"], body)
        )
        path = request.url.path
        if path.endswith("/files"):
            page = int(request.url.params["page"])
            count = 100 if page == 1 else 3
            return httpx.Response(
                200,
                json=[
                    {
                        "filename": f"f{page}-{i}.py",
                        "status": "modified",
                        "additions": 1,
                        "deletions": 0,
                    }
                    for i in range(count)
                ],
            )
        if path.endswith("/pulls/7") and request.headers["Accept"] == "application/vnd.github.diff":
            return httpx.Response(200, text="diff --git a/x b/x\n")
        if path.endswith("/pulls/7"):
            return httpx.Response(
                200,
                json={
                    "number": 7,
                    "title": "t",
                    "state": "open",
                    "head": {
                        "sha": SHA,
                        "ref": "feat",
                        "repo": {"clone_url": "https://github.com/o/r.git"},
                    },
                    "base": {"ref": "main"},
                },
            )
        if path.endswith("/check-runs"):
            return httpx.Response(201, json={"id": 99, "status": "in_progress"})
        if "/check-runs/" in path:
            return httpx.Response(
                200,
                json={"id": 99, "status": body.get("status"), "conclusion": body.get("conclusion")},
            )
        if path.endswith("/reviews"):
            return httpx.Response(200, json={"id": 5, "state": body["event"]})
        if path.endswith("/comments"):
            return httpx.Response(201, json={"id": 6})
        return httpx.Response(404, json={"message": "Not Found"})


@pytest.fixture
def gh():
    fake = FakeGitHub()
    client = GitHubClient(
        read_token="READ", write_token="WRITE", transport=httpx.MockTransport(fake)
    )
    return client, fake


def test_reads_use_the_read_token(gh):
    client, fake = gh
    pr = client.get_pr("octo", "shop", 7)
    assert pr["head_sha"] == SHA and pr["base_ref"] == "main"
    assert fake.calls[-1][2] == "Bearer READ"


def test_pr_files_paginate(gh):
    client, _ = gh
    files = client.get_pr_files("octo", "shop", 7)
    assert len(files) == 103 and files[0]["filename"] == "f1-0.py"


def test_diff_uses_diff_media_type(gh):
    client, _ = gh
    assert client.get_pr_diff("octo", "shop", 7).startswith("diff --git")


def test_writes_use_the_write_token(gh):
    client, fake = gh
    assert client.create_check_run("octo", "shop", SHA)["id"] == 99
    method, path, auth, body = fake.calls[-1]
    assert (method, auth, body["name"], body["status"]) == (
        "POST",
        "Bearer WRITE",
        "CodeGuardian AI",
        "in_progress",
    )


def test_annotations_are_sent_fifty_at_a_time(gh):
    client, fake = gh
    notes = [
        {"path": "a.py", "start_line": i, "annotation_level": "failure", "message": "m"}
        for i in range(1, 121)
    ]
    result = client.update_check_run(
        "octo", "shop", 99, conclusion="failure", summary="3 blocking findings", annotations=notes
    )
    patches = [c for c in fake.calls if c[0] == "PATCH"]
    assert [len(c[3]["output"]["annotations"]) for c in patches] == [50, 20, 50]
    assert patches[-1][3]["conclusion"] == "failure" and result["annotations"] == 120


def test_completed_check_needs_a_valid_conclusion(gh):
    client, _ = gh
    with pytest.raises(GitHubError):
        client.update_check_run("octo", "shop", 99, conclusion=None)
    with pytest.raises(GitHubError):
        client.update_check_run("octo", "shop", 99, conclusion="maybe")


def test_review_events_are_validated_and_secrets_masked(gh):
    client, fake = gh
    with pytest.raises(GitHubError):
        client.submit_review("octo", "shop", 7, "MERGE", "x")
    client.submit_review("octo", "shop", 7, "REQUEST_CHANGES", 'found DB_PASSWORD = "hunter22"')
    assert "hunter22" not in fake.calls[-1][3]["body"]


@pytest.mark.parametrize(("owner", "repo"), [("../x", "r"), ("o", "r/../../x"), ("", "r")])
def test_bad_repo_names_rejected(gh, owner, repo):
    client, _ = gh
    with pytest.raises(GitHubError):
        client.get_pr(owner, repo, 1)


def test_bad_sha_rejected(gh):
    client, _ = gh
    with pytest.raises(GitHubError):
        client.create_check_run("octo", "shop", "main")


def test_missing_token_is_an_error(monkeypatch):
    for var in ("GITHUB_TOKEN", "GITHUB_READ_TOKEN", "GITHUB_WRITE_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    client = GitHubClient(transport=httpx.MockTransport(FakeGitHub()))
    with pytest.raises(GitHubError, match="token"):
        client.get_pr("octo", "shop", 7)


def test_http_errors_surface(gh):
    client, _ = gh
    with pytest.raises(GitHubError, match="404"):
        client._request("GET", "/nope")
