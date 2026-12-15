"""LLM deny-list (security section 9): sensitive files never reach the model."""

from __future__ import annotations

import asyncio

import pytest

from common.denylist import DEFAULT_PATTERNS, is_denied, parse_patterns
from services.code_validator_agent import validator as cv
from services.code_validator_agent.memory import InMemoryFeedbackStore
from services.scanner_agent.analyst import build_tools
from services.scanner_agent.planner import source_files
from tests.test_validators import FakeModel, FakeToolbox, finding


@pytest.mark.parametrize(
    "path",
    [
        ".env",
        "config/.env.production",
        "deploy/prod.env",
        "certs/server.pem",
        "keys/app.key",
        "home/id_rsa",
        "credentials.json",
        "secrets/db.py",
        "app/secrets/tokens.py",
        "data/customers/list.json",
        "exports/orders.csv",
        "local.sqlite3",
    ],
)
def test_sensitive_paths_are_denied(path):
    assert is_denied(path, DEFAULT_PATTERNS)


@pytest.mark.parametrize(
    "path", ["shop/db.py", "shop/settings.py", "app/secrets_manager.py", "README.md", "env.py"]
)
def test_ordinary_code_is_not_denied(path):
    assert not is_denied(path, DEFAULT_PATTERNS)


def test_patterns_setting():
    assert parse_patterns(None) == DEFAULT_PATTERNS
    assert parse_patterns("") == ()  # empty turns the deny-list off
    assert parse_patterns(" *.csv , vault/* ") == ("*.csv", "vault/*")
    assert not is_denied(".env", ())


def test_planner_never_selects_denied_files():
    paths = ["shop/db.py", "secrets/keys.py", "app/secrets/x.py"]
    assert source_files(paths, DEFAULT_PATTERNS) == ["shop/db.py"]


class SearchToolbox:
    def __init__(self):
        self.reads = []

    async def read_file(self, repo, path, start, end):
        self.reads.append(path)
        return "1: SECRET=abc"

    async def search_code(self, repo, query, regex=False):
        return [
            {"file": "shop/db.py", "line": 3, "text": "password = get()"},
            {"file": ".env", "line": 1, "text": "PASSWORD=hunter2"},
        ]


def test_scanner_tools_refuse_and_filter_denied_files():
    tb = SearchToolbox()
    tools = {t.name: t for t in build_tools(tb, "r", rag_top_k=0, deny=DEFAULT_PATTERNS)}
    refused = asyncio.run(tools["read_file"].coroutine(path=".env"))
    assert refused.startswith("Refused") and tb.reads == []
    hits = asyncio.run(tools["search_code"].coroutine(query="password"))
    assert "shop/db.py:3" in hits and ".env" not in hits and "hunter2" not in hits


def test_validator_confirms_denied_files_by_evidence_without_the_model():
    lines = ["DB_PASSWORD = 'hunter2hunter2'"]
    secret = finding(
        id="S1",
        file_path="config/prod.env",
        start_line=1,
        end_line=1,
        evidence=lines[0],
        category="vulnerability",
        severity="critical",
        cwe="CWE-798",
        source="gitleaks",
        title="Hard-coded password",
    )
    asked = []
    result = asyncio.run(
        cv.CodeValidator(
            FakeToolbox(files={"config/prod.env": lines}),
            FakeModel(lambda m: asked.append(m)),
            InMemoryFeedbackStore(),
            deny=DEFAULT_PATTERNS,
        ).validate("r", [secret])
    )
    assert asked == []  # the model was never called
    assert [f.id for f in result.validated] == ["S1"]
    v = result.validated[0]
    assert "hunter2hunter2" not in v.evidence  # masked
    assert "deny-list" in v.explanation
