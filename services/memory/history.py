"""New / existing / fixed tagging across scans.

A finding is identified by its fingerprint (rule + file path + hash of the normalised
evidence), so it keeps its identity when code above it moves.

- new: fingerprint not open in memory before this scan
- existing: fingerprint already open from an earlier scan
- fixed: open in memory, not found by this scan, and the scan covered its file

A finding is marked fixed only when the scan was complete and covered the finding's file
(diff scans only touch changed files), and it is never marked fixed while suppressed:
suppressed findings are still present, just hidden from the main list.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from common.models import Finding
from services.memory.models import ChangeTag, FindingRecord, FindingStatus, RunRecord, now
from services.memory.store import MemoryStore


@dataclass
class ChangeSet:
    tags: dict[str, ChangeTag] = field(default_factory=dict)  # finding id -> tag
    fixed: list[FindingRecord] = field(default_factory=list)

    @property
    def new(self) -> int:
        return sum(1 for t in self.tags.values() if t is ChangeTag.NEW)

    @property
    def existing(self) -> int:
        return sum(1 for t in self.tags.values() if t is ChangeTag.EXISTING)


def record_scan(
    memory: MemoryStore,
    repo: str,
    run_id: str,
    findings: list[Finding],
    *,
    suppressed: list[Finding] = (),
    complete: bool,
    scanned_files: set[str] | None = None,
) -> ChangeSet:
    """Compare this scan with memory, update the findings container and return the tags.

    scanned_files: files the scan covered (None = whole repository).
    """
    stamp = now()
    previous = {r.fingerprint: r for r in memory.findings(repo)}
    changes = ChangeSet()
    seen: set[str] = set()
    tag_by_fp: dict[str, ChangeTag] = {}
    updates: list[FindingRecord] = []

    for f, in_main_list in [*((f, True) for f in findings), *((f, False) for f in suppressed)]:
        fp = f.fingerprint()
        if fp in seen:
            if in_main_list:  # same issue listed twice: same tag as the first
                changes.tags[f.id] = tag_by_fp.get(fp, ChangeTag.NEW)
            continue
        seen.add(fp)
        old = previous.get(fp)
        if in_main_list:
            was_open = old is not None and old.status is FindingStatus.OPEN
            changes.tags[f.id] = ChangeTag.EXISTING if was_open else ChangeTag.NEW
            tag_by_fp[fp] = changes.tags[f.id]
        if old is None:
            updates.append(
                FindingRecord(
                    id=fp,
                    repo=repo,
                    fingerprint=fp,
                    finding=f,
                    first_seen_run=run_id,
                    first_seen_at=stamp,
                    last_seen_run=run_id,
                    last_seen_at=stamp,
                )
            )
        else:
            updates.append(
                old.model_copy(
                    update={
                        "finding": f,
                        "status": FindingStatus.OPEN,
                        "last_seen_run": run_id,
                        "last_seen_at": stamp,
                        "times_seen": old.times_seen + 1,
                        "fixed_run": None,
                        "fixed_at": None,
                    }
                )
            )

    if complete:
        for fp, old in previous.items():
            if fp in seen or old.status is not FindingStatus.OPEN:
                continue
            if scanned_files is not None and old.finding.file_path not in scanned_files:
                continue
            fixed = old.model_copy(
                update={"status": FindingStatus.FIXED, "fixed_run": run_id, "fixed_at": stamp}
            )
            updates.append(fixed)
            changes.fixed.append(fixed)

    memory.upsert_findings(updates)
    return changes


def start_run(memory: MemoryStore, repo: str, run_id: str) -> RunRecord:
    run = RunRecord(id=run_id, repo=repo, started_at=now())
    memory.save_run(run)
    return run
