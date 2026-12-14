import json

import pytest
from pydantic import ValidationError

from common.models import Category, Finding, FindingList, Severity


def test_sample_finding_validates(make_finding):
    f = make_finding()
    assert f.category is Category.VULNERABILITY
    assert f.severity is Severity.CRITICAL
    assert f.is_blocking_kind


def test_finding_round_trips_through_json(make_finding):
    f = make_finding()
    again = Finding.model_validate_json(f.model_dump_json())
    assert again == f


def test_guide_example_json_validates():
    raw = json.dumps(
        {
            "id": "CG-0007",
            "category": "vulnerability",
            "severity": "critical",
            "title": "SQL injection through string-formatted query",
            "file_path": "app/db/users.py",
            "start_line": 42,
            "end_line": 47,
            "evidence": "query = \"SELECT * FROM users WHERE name = '%s'\" % name",
            "explanation": "User-controlled input is concatenated into the SQL statement.",
            "cwe": "CWE-89",
            "owasp": "A03:2021 Injection",
            "suggested_fix": "Use a parameterised query.",
        }
    )
    f = Finding.model_validate_json(raw)
    assert f.confidence == 0.0 and f.validated is False


@pytest.mark.parametrize(
    "overrides",
    [
        {"end_line": 10, "start_line": 20},
        {"start_line": 0},
        {"cwe": "89"},
        {"owasp": "Injection"},
        {"confidence": 1.5},
        {"category": "style"},
        {"severity": "high"},
        {"evidence": ""},
        {"evidence": "   "},
        {"unexpected_field": "x"},
    ],
)
def test_invalid_findings_are_rejected(make_finding, overrides):
    with pytest.raises(ValidationError):
        make_finding(**overrides)


@pytest.mark.parametrize(
    "path", ["../etc/passwd", "/etc/passwd", "C:/Windows/win.ini", "app/../../secret.txt", ""]
)
def test_paths_outside_the_repository_are_rejected(make_finding, path):
    with pytest.raises(ValidationError):
        make_finding(file_path=path)


def test_paths_are_normalised(make_finding):
    assert make_finding(file_path="app\\db\\users.py").file_path == "app/db/users.py"
    assert make_finding(file_path="./app/db/users.py").file_path == "app/db/users.py"


def test_cwe_is_upper_cased(make_finding):
    assert make_finding(cwe="cwe-89").cwe == "CWE-89"


def test_fingerprint_ignores_line_moves_and_whitespace(make_finding):
    a = make_finding(start_line=42, end_line=47, evidence="query = 'x' %  name")
    b = make_finding(start_line=90, end_line=95, evidence="query  =  'x' % name")
    assert a.fingerprint() == b.fingerprint()


def test_fingerprint_changes_with_file_rule_or_code(make_finding):
    base = make_finding().fingerprint()
    assert make_finding(file_path="app/other.py").fingerprint() != base
    assert make_finding(rule_id="B602").fingerprint() != base
    assert make_finding(evidence="something else").fingerprint() != base


def test_code_smells_never_count_as_blocking(make_finding):
    smell = make_finding(category=Category.CODE_SMELL, severity=Severity.CRITICAL)
    assert not smell.is_blocking_kind


def test_finding_list_wraps_findings(make_finding):
    assert FindingList(findings=[make_finding()]).findings[0].id == "CG-0001"
    assert FindingList().findings == []
