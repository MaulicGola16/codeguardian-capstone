"""Workflow state (project guide, section 4.8).

Everything in the state is JSON-friendly (findings are stored as dicts) so the
checkpointer can persist it and a restarted process can resume a run. Fields that
parallel scan branches write to use an ``operator.add`` reducer, which merges the
branches' results instead of letting the last one win.
"""

from __future__ import annotations

import operator
from typing import Annotated, TypedDict


class ScanState(TypedDict, total=False):
    # request
    scan_id: str
    repo: str
    mode: str  # "full" or "pr"
    source: dict  # {"local": folder} or {"url": ..., "ref": ...}
    files: list[str] | None  # changed files in PR mode
    pr: dict | None  # {"repo": "owner/name", "number": 1, "head_sha": ...} (Phase 10)
    deadline: float  # epoch seconds: global time budget
    started_at: str
    fault: str | None  # test-only fault injection ("corrupt_report", "corrupt_report_once")
    diff: str | None  # PR diff (neighbouring files that call changed functions are scanned)
    memory_repo: str  # repository key for memory and feedback ('owner/name' for PRs)
    scanned_files: list[str] | None  # files covered (PR: changed files plus neighbours)

    # prepare_repo
    file_inventory: list[str]
    static_findings: list[dict]
    scan_plan: dict  # inventory, ranking and skipped files from the scanner's plan step
    file_groups: list[list[dict]]
    plan_complete: bool

    # scan (fan-out branches merge through these reducers)
    candidate_findings: Annotated[list[dict], operator.add]
    group_reports: Annotated[list[dict], operator.add]

    # validate_findings
    scan_complete: bool
    validated_findings: list[dict]
    suppressed_findings: list[dict]
    validation: dict
    changes: dict  # finding id -> "new" | "existing"
    fixed_findings: list[dict]

    # build_report / validate_report
    report_draft: dict
    report_status: str  # "approved" | "rejected"
    report_defects: list[dict]
    excluded_findings: list[dict]
    retry_count: int

    # decide_pr / human_review / publish
    decision: dict
    human_decision: dict | None
    report_uri: str | None

    status: str  # running | awaiting_review | completed | failed
    failed: bool
    error_code: str | None  # error taxonomy code of the failure (common/errors.py)
    failed_step: str | None  # graph node that failed
    errors: Annotated[list[str], operator.add]
    trace: Annotated[list[dict], operator.add]  # one entry per agent call (A2A hop)


class ScanBranch(TypedDict):
    """Input of one parallel scan branch (sent with LangGraph's Send)."""

    scan_id: str
    repo: str
    group: list[dict]
    static_findings: list[dict]
    deadline: float
    max_tokens: int  # this branch's share of the scan's remaining token budget
