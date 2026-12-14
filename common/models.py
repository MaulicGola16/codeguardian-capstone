"""The Finding schema that every agent exchanges (project guide, section 4.2).

One typed structure means findings can be validated, stored, compared across
scans and checked by the Report Validation Agent without guessing at shapes.
"""

from __future__ import annotations

import hashlib
import re
from enum import StrEnum
from pathlib import PurePosixPath

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Category(StrEnum):
    VULNERABILITY = "vulnerability"
    BUG = "bug"
    CODE_SMELL = "code_smell"
    ERROR = "error"


class Severity(StrEnum):
    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Higher is worse; use for sorting and comparisons."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {Severity.CRITICAL: 3, Severity.MAJOR: 2, Severity.MINOR: 1, Severity.INFO: 0}

_CWE_RE = re.compile(r"^CWE-\d{1,5}$")
# "A03:2021" optionally followed by a name, e.g. "A03:2021 Injection"
_OWASP_RE = re.compile(r"^A(0[1-9]|10):20\d{2}(\s.+)?$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def normalise_snippet(snippet: str) -> str:
    """Collapse all whitespace so reformatting code does not change a fingerprint."""
    return " ".join(snippet.split())


class Finding(BaseModel):
    """One issue found in the code. LLM output must fit this exactly."""

    # No whitespace stripping: evidence must match the file byte for byte, indentation included.
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    category: Category
    severity: Severity
    title: str = Field(min_length=1)
    file_path: str = Field(description="Path relative to the repository root, '/' separated")
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    evidence: str = Field(min_length=1, description="Exact code snippet from the repo")
    explanation: str
    rule_id: str | None = None  # e.g. Semgrep or Bandit rule
    cwe: str | None = None  # e.g. CWE-89
    owasp: str | None = None  # e.g. A03:2021 Injection
    suggested_fix: str
    source: str | None = Field(
        default=None,
        description="What produced it: semgrep, bandit, pip-audit, gitleaks, ruff, llm",
    )
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)  # set by Code Validation Agent
    validated: bool = False

    @field_validator("file_path")
    @classmethod
    def _relative_path_inside_repo(cls, value: str) -> str:
        value = value.replace("\\", "/")
        path = PurePosixPath(value)
        if not value or path.is_absolute() or _WINDOWS_DRIVE_RE.match(value) or ".." in path.parts:
            raise ValueError("file_path must be a relative path inside the repository")
        return str(path)

    @field_validator("id", "title", "evidence")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be blank")
        return value

    @field_validator("cwe")
    @classmethod
    def _well_formed_cwe(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.upper()
        if not _CWE_RE.match(value):
            raise ValueError("cwe must look like 'CWE-89'")
        return value

    @field_validator("owasp")
    @classmethod
    def _well_formed_owasp(cls, value: str | None) -> str | None:
        if value is not None and not _OWASP_RE.match(value):
            raise ValueError("owasp must look like 'A03:2021' or 'A03:2021 Injection'")
        return value

    @model_validator(mode="after")
    def _line_range_in_order(self) -> Finding:
        if self.end_line < self.start_line:
            raise ValueError("end_line must be greater than or equal to start_line")
        return self

    @property
    def is_blocking_kind(self) -> bool:
        """Critical or major vulnerability, bug or error: the kind the PR gate blocks on."""
        return (
            self.category is not Category.CODE_SMELL and self.severity.rank >= Severity.MAJOR.rank
        )

    def fingerprint(self) -> str:
        """Stable id across scans: rule + path + hash of the normalised snippet.

        Line numbers are left out on purpose, so a finding keeps its identity when
        code above it moves. Used for new / existing / fixed tagging and for
        suppressing findings a developer marked as false positive.
        """
        rule = self.rule_id or self.title.lower()
        snippet_hash = hashlib.sha256(normalise_snippet(self.evidence).encode()).hexdigest()
        raw = "|".join((rule, self.file_path, snippet_hash))
        return hashlib.sha256(raw.encode()).hexdigest()[:32]


class FindingList(BaseModel):
    """Wrapper for structured LLM output, which needs an object at the top level."""

    findings: list[Finding] = Field(default_factory=list)
