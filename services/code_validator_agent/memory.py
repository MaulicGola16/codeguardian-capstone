"""Long-term feedback memory: findings a developer marked as false positive or accepted.

The JSON and in-memory stores serve local runs and tests; ``services.memory.CosmosMemory``
implements the same ``FeedbackStore`` interface on the Cosmos DB ``feedback`` container.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, Field, model_validator

from common.models import Finding


class FeedbackDecision(StrEnum):
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    FIXED = "fixed"


SUPPRESSING = {FeedbackDecision.FALSE_POSITIVE, FeedbackDecision.ACCEPTED_RISK}


class FeedbackEntry(BaseModel):
    """One developer decision. Matches by exact fingerprint, or by rule and path pattern."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    repo: str
    decision: FeedbackDecision
    fingerprint: str | None = None
    rule_id: str | None = None
    path_pattern: str | None = Field(default=None, description="glob such as tests/**")
    reason: str = ""
    user: str = "unknown"
    created_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds"))

    @model_validator(mode="after")
    def _needs_a_key(self) -> FeedbackEntry:
        if not self.fingerprint and not (self.rule_id and self.path_pattern):
            raise ValueError("feedback needs a fingerprint, or a rule_id with a path_pattern")
        return self

    def matches(self, finding: Finding) -> bool:
        if self.fingerprint:
            return self.fingerprint == finding.fingerprint()
        return finding.rule_id == self.rule_id and fnmatchcase(
            finding.file_path, self.path_pattern or ""
        )


class FeedbackStore(Protocol):
    def entries(self, repo: str) -> list[FeedbackEntry]: ...


class InMemoryFeedbackStore:
    def __init__(self, entries: list[FeedbackEntry] | None = None):
        self._entries = list(entries or [])

    def add(self, entry: FeedbackEntry) -> None:
        self._entries.append(entry)

    def entries(self, repo: str) -> list[FeedbackEntry]:
        return [e for e in self._entries if e.repo == repo]


class JsonFeedbackStore(InMemoryFeedbackStore):
    """Feedback kept in a local JSON file (a list of entries)."""

    def __init__(self, path: Path):
        self._path = path
        data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
        super().__init__([FeedbackEntry.model_validate(item) for item in data])

    def add(self, entry: FeedbackEntry) -> None:
        super().add(entry)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(
            json.dumps([e.model_dump(mode="json") for e in self._entries], indent=1),
            encoding="utf-8",
        )


def find_suppression(entries: list[FeedbackEntry], finding: Finding) -> FeedbackEntry | None:
    return next((e for e in entries if e.decision in SUPPRESSING and e.matches(finding)), None)
