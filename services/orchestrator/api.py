"""Orchestrator API.

    uvicorn services.orchestrator.api:app --port 8000

    POST /scans                 start a scan (full repository or PR mode); 202 + scan id
    GET  /scans/{id}            status, current step, summary, decision, errors
    GET  /scans/{id}/report     the published report
    POST /scans/{id}/review     resume a blocked PR scan with a reviewer decision
    GET  /health

Set ORCHESTRATOR_API_TOKEN to require ``Authorization: Bearer <token>``. Scanning a
local folder (``local``) is for development and is refused unless
ORCHESTRATOR_ALLOW_LOCAL=1; fault injection needs ORCHESTRATOR_ALLOW_FAULTS=1.
"""

# No `from __future__ import annotations`: FastAPI must resolve the local Annotated aliases.
import hmac
import os
import re
from contextlib import asynccontextmanager
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field, model_validator

from common.config import get_settings
from common.logging import configure_logging
from services.memory.checkpointer import async_sqlite_checkpointer
from services.memory.store import memory_from_settings
from services.orchestrator.graph import Deps, build_graph
from services.orchestrator.service import Orchestrator
from services.orchestrator.storage import LocalReportStore

_REPO_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_SCAN_ID = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


class ScanRequest(BaseModel):
    repo_url: str | None = Field(default=None, max_length=500)
    ref: str | None = Field(default=None, max_length=200)
    local: str | None = Field(default=None, max_length=200)
    repo_id: str | None = Field(default=None, max_length=100)
    mode: Literal["full", "pr"] = "full"
    files: list[str] | None = Field(default=None, max_length=500)
    pr: dict | None = None
    fault: Literal["corrupt_report", "corrupt_report_once"] | None = None

    @model_validator(mode="after")
    def _source(self) -> "ScanRequest":
        if bool(self.repo_url) == bool(self.local):
            raise ValueError("give exactly one of repo_url or local")
        if self.repo_id and not _REPO_ID.match(self.repo_id):
            raise ValueError("invalid repo_id")
        if self.local and not self.repo_id:
            raise ValueError("repo_id is required with local")
        if self.mode == "pr" and not self.files:
            raise ValueError("PR mode needs the changed files")
        return self


class ReviewRequest(BaseModel):
    action: Literal["override", "keep_block"]
    reviewer: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=3, max_length=1000)


def _repo_id_from(req: ScanRequest) -> str:
    if req.repo_id:
        return req.repo_id
    name = req.repo_url.rstrip("/").removesuffix(".git").split("/")[-1]
    return re.sub(r"[^A-Za-z0-9._-]", "-", name)[:100] or "repo"


def create_app(orchestrator: Orchestrator | None = None, token: str | None = None) -> FastAPI:
    expected = token or os.environ.get("ORCHESTRATOR_API_TOKEN") or None
    state: dict = {"orch": orchestrator}

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if state["orch"] is not None:
            yield
            return
        configure_logging()
        from common.telemetry import configure_telemetry

        configure_telemetry("orchestrator")
        s = get_settings()
        from services.agents.gateway import gateway_from_settings
        from services.pr_gate_agent.publisher import McpGitHub

        deps = Deps(
            agents=gateway_from_settings(s),
            memory=memory_from_settings(s),
            reports=LocalReportStore(s.report_dir),
            settings=s,
            github=McpGitHub(s.github_mcp_url) if s.github_mcp_url else None,
        )
        async with async_sqlite_checkpointer(s.checkpoint_path) as saver:
            orch = Orchestrator(build_graph(deps, saver), deps)
            state["orch"] = orch
            await orch.resume_unfinished(saver)
            yield

    app = FastAPI(title="CodeGuardian orchestrator", version="1.0", lifespan=lifespan)

    def orch() -> Orchestrator:
        return state["orch"]

    def authorise(authorization: Annotated[str | None, Header()] = None) -> None:
        if expected is None:
            return
        given = (authorization or "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(given.encode(), expected.encode()):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing or wrong token")

    def scan_id_param(scan_id: str) -> str:
        if not _SCAN_ID.match(scan_id):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown scan")
        return scan_id

    Orch = Annotated[Orchestrator, Depends(orch)]
    ScanId = Annotated[str, Depends(scan_id_param)]
    auth = [Depends(authorise)]

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/scans", status_code=status.HTTP_202_ACCEPTED, dependencies=auth)
    async def start_scan(req: ScanRequest, o: Orch) -> dict:
        if req.local and os.environ.get("ORCHESTRATOR_ALLOW_LOCAL") != "1":
            raise HTTPException(status.HTTP_403_FORBIDDEN, "local sources are disabled")
        if req.fault and os.environ.get("ORCHESTRATOR_ALLOW_FAULTS") != "1":
            raise HTTPException(status.HTTP_403_FORBIDDEN, "fault injection is disabled")
        source = {"local": req.local} if req.local else {"url": req.repo_url, "ref": req.ref}
        scan_id = await o.start(
            source=source,
            repo=_repo_id_from(req),
            mode=req.mode,
            files=req.files,
            pr=req.pr,
            fault=req.fault,
        )
        return {"scan_id": scan_id, "status": "running", "links": {"self": f"/scans/{scan_id}"}}

    @app.get("/scans/{scan_id}", dependencies=auth)
    async def get_scan(scan_id: ScanId, o: Orch) -> dict:
        info = await o.status(scan_id)
        if info is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown scan")
        return info

    @app.get("/scans/{scan_id}/report", dependencies=auth)
    async def get_report(scan_id: ScanId, o: Orch) -> dict:
        report = o.deps.reports.load(scan_id)
        if report is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no published report for this scan")
        return report

    @app.get("/scans/{scan_id}/report.html", dependencies=auth, response_class=HTMLResponse)
    async def get_report_html(scan_id: ScanId, o: Orch) -> HTMLResponse:
        """The report as one printable page (report specification, section 7)."""
        from common.report_html import render_html

        report = o.deps.reports.load(scan_id)
        if report is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no published report for this scan")
        return HTMLResponse(
            render_html(report),
            headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"},
        )

    @app.post("/scans/{scan_id}/review", status_code=status.HTTP_202_ACCEPTED, dependencies=auth)
    async def review_scan(scan_id: ScanId, req: ReviewRequest, o: Orch) -> dict:
        allowed = {
            r.strip().lower() for r in o.deps.settings.override_reviewers.split(",") if r.strip()
        }
        if req.action == "override" and req.reviewer.lower() not in allowed:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                "reviewer is not allowed to override (OVERRIDE_REVIEWERS)",
            )
        if not await o.review(scan_id, req.model_dump()):
            raise HTTPException(status.HTTP_409_CONFLICT, "scan is not waiting for a review")
        return {"scan_id": scan_id, "status": "running"}

    from services.orchestrator import webhook

    webhook.register(
        app, orch, lambda: state["orch"].deps.settings, lambda: state["orch"].deps.github
    )
    return app


app = create_app()
