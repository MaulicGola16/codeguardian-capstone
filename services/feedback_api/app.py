"""Feedback API.

    uvicorn services.feedback_api.app:app --port 8300

    POST /feedback            record a decision for a finding (by id or fingerprint)
                              or for a rule in a path pattern
    GET  /feedback?repo=...   decisions for a repository
    GET  /findings?repo=...   findings in memory (status=open|fixed)
    GET  /runs?repo=...       scan runs
    GET  /health

Every decision is stored with the user and a UTC timestamp. When FEEDBACK_API_TOKEN is
set, requests need ``Authorization: Bearer <token>`` (Entra ID replaces this when the
service is deployed behind Container Apps authentication).
"""

# No `from __future__ import annotations`: FastAPI must resolve the local Annotated aliases.
import hmac
import os
import re
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator, model_validator

from services.code_validator_agent.memory import FeedbackDecision, FeedbackEntry
from services.memory.models import FindingRecord, FindingStatus, RunRecord
from services.memory.store import MemoryStore, memory_from_settings

_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")


def _check_repo(value: str) -> str:
    if not _REPO.match(value):
        raise ValueError("invalid repository name")
    return value


class FeedbackRequest(BaseModel):
    repo: str
    decision: FeedbackDecision
    user: str = Field(min_length=1, max_length=100)
    reason: str = Field(default="", max_length=1000)
    finding_id: str | None = Field(default=None, max_length=100)
    fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    rule_id: str | None = Field(default=None, max_length=200)
    path_pattern: str | None = Field(default=None, max_length=300)

    @field_validator("repo")
    @classmethod
    def _repo(cls, value: str) -> str:
        return _check_repo(value)

    @model_validator(mode="after")
    def _target(self) -> "FeedbackRequest":
        targets = [bool(self.finding_id), bool(self.fingerprint), bool(self.rule_id)]
        if sum(targets) != 1:
            raise ValueError("give exactly one of finding_id, fingerprint or rule_id")
        if self.rule_id and not self.path_pattern:
            raise ValueError("rule_id needs a path_pattern, such as 'tests/**'")
        if self.decision is not FeedbackDecision.FIXED and not self.reason.strip():
            raise ValueError("a reason is required for false_positive and accepted_risk")
        return self


def create_app(memory: MemoryStore | None = None, token: str | None = None) -> FastAPI:
    app = FastAPI(title="CodeGuardian feedback API", version="1.0")
    state = {"memory": memory}
    expected = token or os.environ.get("FEEDBACK_API_TOKEN") or None  # empty = no token

    def get_memory() -> MemoryStore:
        if state["memory"] is None:
            state["memory"] = memory_from_settings()
        return state["memory"]

    def authorise(authorization: Annotated[str | None, Header()] = None) -> None:
        if expected is None:
            return
        given = (authorization or "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(given.encode(), expected.encode()):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing or wrong token")

    def repo_param(repo: Annotated[str, Query(min_length=1, max_length=200)]) -> str:
        try:
            return _check_repo(repo)
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc

    Mem = Annotated[MemoryStore, Depends(get_memory)]
    Repo = Annotated[str, Depends(repo_param)]

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.post(
        "/feedback",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(authorise)],
    )
    def add_feedback(body: FeedbackRequest, mem: Mem) -> FeedbackEntry:
        fingerprint = body.fingerprint
        if body.finding_id:
            match = [r for r in mem.findings(body.repo) if r.finding.id == body.finding_id]
            if not match:
                raise HTTPException(
                    status.HTTP_404_NOT_FOUND, f"no finding {body.finding_id!r} in {body.repo}"
                )
            fingerprint = match[0].fingerprint
        entry = FeedbackEntry(
            repo=body.repo,
            decision=body.decision,
            fingerprint=fingerprint,
            rule_id=None if fingerprint else body.rule_id,
            path_pattern=None if fingerprint else body.path_pattern,
            reason=body.reason.strip(),
            user=body.user.strip(),
        )
        from common.telemetry import record_feedback

        record_feedback(str(body.decision))
        return mem.add_feedback(entry)

    @app.get("/feedback", dependencies=[Depends(authorise)])
    def list_feedback(repo: Repo, mem: Mem) -> list[FeedbackEntry]:
        return mem.entries(repo)

    @app.get("/findings", dependencies=[Depends(authorise)])
    def list_findings(
        repo: Repo, mem: Mem, status_: Annotated[FindingStatus | None, Query(alias="status")] = None
    ) -> list[FindingRecord]:
        return mem.findings(repo, status_)

    @app.get("/runs", dependencies=[Depends(authorise)])
    def list_runs(repo: Repo, mem: Mem) -> list[RunRecord]:
        return mem.runs(repo)

    return app


app = create_app()
