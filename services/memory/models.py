"""Documents stored in long-term memory."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field

from common.models import Finding


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class FindingStatus(StrEnum):
    OPEN = "open"
    FIXED = "fixed"


class ChangeTag(StrEnum):
    NEW = "new"
    EXISTING = "existing"


class FindingRecord(BaseModel):
    """One finding across scans, keyed by its stable fingerprint."""

    id: str  # the fingerprint (Cosmos id, unique within the repo partition)
    repo: str
    fingerprint: str
    finding: Finding  # latest version (lines may move between scans)
    status: FindingStatus = FindingStatus.OPEN
    first_seen_run: str
    first_seen_at: str
    last_seen_run: str
    last_seen_at: str
    times_seen: int = 1
    fixed_run: str | None = None
    fixed_at: str | None = None


class RunRecord(BaseModel):
    id: str  # run id
    repo: str
    started_at: str
    finished_at: str | None = None
    complete: bool = False
    candidates: int = 0
    validated: int = 0
    rejected: int = 0
    suppressed: int = 0
    new: int = 0
    existing: int = 0
    fixed: int = 0
    report_id: str | None = None
    errors: list[str] = Field(default_factory=list)
    error_code: str | None = None  # error taxonomy code when the run failed (v1.1, 7.9)
    failed_step: str | None = None
    pr: dict | None = None  # owner, repo, number, head_sha (PR scans)
    decision: dict | None = None  # gate decision, including any reviewer override
