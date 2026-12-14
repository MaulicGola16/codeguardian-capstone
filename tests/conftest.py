from __future__ import annotations

import pytest

from common.models import Category, Finding, Severity


@pytest.fixture
def make_finding():
    """Build a valid Finding, overriding only what a test cares about."""

    def _make(**overrides) -> Finding:
        data = {
            "id": "CG-0001",
            "category": Category.VULNERABILITY,
            "severity": Severity.CRITICAL,
            "title": "SQL injection through string-formatted query",
            "file_path": "app/db/users.py",
            "start_line": 42,
            "end_line": 47,
            "evidence": "query = \"SELECT * FROM users WHERE name = '%s'\" % name",
            "explanation": "User input is concatenated into the SQL statement.",
            "rule_id": "B608",
            "cwe": "CWE-89",
            "owasp": "A03:2021 Injection",
            "suggested_fix": 'cursor.execute("SELECT * FROM users WHERE name = %s", (name,))',
            "confidence": 0.94,
            "validated": True,
        }
        data.update(overrides)
        return Finding.model_validate(data)

    return _make
