"""Converters tested with recorded tool output, so no analyser has to be installed."""

import pytest

from common.models import Category, Severity
from mcp_servers.analysis_mcp import normalisers as norm


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "db.py").write_text(
        "import sqlite3\n\n"
        "def find(cur, name):\n"
        "    q = \"SELECT * FROM u WHERE n = '%s'\" % name\n"
        "    cur.execute(q)\n"
    )
    (tmp_path / "app" / "conf.py").write_text('API_TOKEN = "abcd1234efgh5678"\n')
    (tmp_path / "requirements.txt").write_text("requests>=2\nPyYAML==5.3.1\n")
    return norm.SourceReader(tmp_path)


SEMGREP = {
    "results": [
        {
            "check_id": "rules.cg-python-sql-injection",
            "path": "app\\db.py",
            "start": {"line": 4},
            "end": {"line": 4},
            "extra": {
                "message": "SQL statement built with string formatting. More text.",
                "severity": "ERROR",
                "lines": "requires login",
                "metadata": {
                    "cwe": ["CWE-89: Improper Neutralization"],
                    "owasp": ["A03:2021 - Injection"],
                    "category": "security",
                    "fix": "use parameters",
                },
            },
        }
    ]
}

BANDIT = {
    "results": [
        {
            "test_id": "B608",
            "filename": "./app/db.py",
            "line_number": 4,
            "line_range": [4],
            "issue_severity": "MEDIUM",
            "issue_confidence": "LOW",
            "issue_text": "Possible SQL injection vector.",
            "issue_cwe": {"id": 89},
            "more_info": "https://bandit.example/b608",
        },
        {
            "test_id": "B404",
            "filename": "./app/db.py",
            "line_number": 1,
            "line_range": [1],
            "issue_severity": "LOW",
            "issue_confidence": "HIGH",
            "issue_text": "import",
            "issue_cwe": {"id": 78},
        },
        {
            "test_id": "B105",
            "filename": "/somewhere/else.py",
            "line_number": 1,
            "line_range": [1],
            "issue_severity": "LOW",
            "issue_confidence": "MEDIUM",
            "issue_text": "pw",
        },
    ]
}


def test_semgrep_finding(repo):
    [f] = norm.from_semgrep(SEMGREP, repo)
    assert f.rule_id == "cg-python-sql-injection"
    assert (f.category, f.severity) == (Category.VULNERABILITY, Severity.CRITICAL)
    assert (f.file_path, f.start_line, f.cwe, f.owasp) == (
        "app/db.py",
        4,
        "CWE-89",
        "A03:2021 Injection",
    )
    assert f.evidence == "    q = \"SELECT * FROM u WHERE n = '%s'\" % name"  # read from file
    assert f.title == "SQL statement built with string formatting"
    assert f.id.startswith("semgrep-") and not f.validated


def test_bandit_drops_import_warnings_and_outside_paths(repo):
    findings = norm.from_bandit(BANDIT, repo)
    assert [f.rule_id for f in findings] == ["B608"]
    assert findings[0].severity is Severity.MAJOR and findings[0].cwe == "CWE-89"


def test_dedupe_merges_tools_and_keeps_the_worst(repo):
    merged = norm.dedupe(norm.from_semgrep(SEMGREP, repo) + norm.from_bandit(BANDIT, repo))
    assert len(merged) == 1
    assert merged[0].source == "semgrep" and merged[0].severity is Severity.CRITICAL
    assert "bandit B608" in merged[0].explanation


def test_dedupe_keeps_different_smells_on_one_line(repo):
    data = [
        {
            "code": "C901",
            "filename": "app/db.py",
            "location": {"row": 3},
            "end_location": {"row": 3},
            "message": "too complex",
        },
        {
            "code": "PLR0913",
            "filename": "app/db.py",
            "location": {"row": 3},
            "end_location": {"row": 3},
            "message": "too many args",
        },
    ]
    assert len(norm.dedupe(norm.from_ruff(data, repo))) == 2


def test_ruff_maps_bugs_errors_and_smells(repo):
    data = [
        {
            "code": "B006",
            "filename": "app/db.py",
            "location": {"row": 3},
            "end_location": {"row": 3},
            "message": "mutable default",
        },
        {
            "code": "F821",
            "filename": "app/db.py",
            "location": {"row": 5},
            "end_location": {"row": 5},
            "message": "undefined name",
        },
        {
            "code": "F401",
            "filename": "app/db.py",
            "location": {"row": 1},
            "end_location": {"row": 1},
            "message": "unused import",
            "fix": {"message": "Remove"},
        },
    ]
    b, e, s = norm.from_ruff(data, repo)
    assert (b.category, b.severity) == (Category.BUG, Severity.MAJOR)
    assert (e.category, e.severity) == (Category.ERROR, Severity.MAJOR)
    assert (s.category, s.severity, s.suggested_fix) == (
        Category.CODE_SMELL,
        Severity.INFO,
        "Remove",
    )


def test_pip_audit_finds_the_requirement_line_once(repo):
    vuln = {
        "id": "PYSEC-2021-142",
        "fix_versions": ["5.4"],
        "aliases": ["CVE-2020-14343"],
        "description": "Arbitrary code execution. More.",
    }
    data = {
        "dependencies": [
            {"name": "pyyaml", "version": "5.3.1", "vulns": [vuln, vuln]},
            {"name": "requests", "version": "2.32.0", "vulns": []},
        ]
    }
    [f] = norm.from_pip_audit(data, repo, str(repo.root / "requirements.txt"))
    assert (f.file_path, f.start_line, f.evidence) == ("requirements.txt", 2, "PyYAML==5.3.1")
    assert f.cwe == "CWE-1395" and "5.4" in f.suggested_fix and "CVE-2020-14343" in f.explanation


def test_secrets_are_masked_in_evidence(repo):
    data = [
        {
            "RuleID": "generic-api-key",
            "Description": "Generic API Key",
            "File": "app/conf.py",
            "StartLine": 1,
            "EndLine": 1,
            "Secret": "abcd1234efgh5678",
            "Match": "REDACTED",
        }
    ]
    [f] = norm.from_gitleaks(data, repo)
    assert "abcd1234efgh5678" not in f.evidence and "abcd1234efgh5678" not in f.model_dump_json()
    assert f.severity is Severity.CRITICAL and f.cwe == "CWE-798"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(["CWE-89: x"], "CWE-89"), ("cwe-79", "CWE-79"), (502, "CWE-502"), (None, None), ([], None)],
)
def test_parse_cwe(raw, expected):
    assert norm.parse_cwe(raw) == expected
