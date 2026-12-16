"""Orchestrator API.

    uvicorn services.orchestrator.api:app --port 8000

    POST /scans                 start a scan (full repository or PR mode); 202 + scan id
    GET  /scans/{id}            status, current step, summary, decision, errors
    GET  /scans/{id}/report     the published report
    POST /scans/{id}/review     resume a blocked PR scan with a reviewer decision
    GET  /scans                 the latest scans (newest first)
    GET  /scans/{id}/report.html  the report as a page
    POST /scans/{id}/feedback   mark a finding of that scan as false positive / accepted risk
    GET  /memory/feedback       developer decisions recorded for a repository
    GET  /info                  what this server allows (local sources, gate scope, model)
    GET  /ui                    the demo UI (static page; it asks for the API token)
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

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field, model_validator

from common.config import get_settings
from common.logging import configure_logging, get_logger
from services.memory.checkpointer import async_sqlite_checkpointer
from services.memory.store import memory_from_settings
from services.orchestrator.graph import Deps, build_graph
from services.orchestrator.service import Orchestrator
from services.orchestrator.storage import LocalReportStore

log = get_logger(__name__)


def now_iso() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).isoformat(timespec="seconds")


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


class FeedbackRequest(BaseModel):
    finding_id: str = Field(min_length=1, max_length=120)
    decision: Literal["false_positive", "accepted_risk"]
    reason: str = Field(min_length=3, max_length=1000)
    user: str = Field(min_length=1, max_length=100)


UI_DIR = os.path.join(os.path.dirname(__file__), "ui")
UI_FILES = {"app.js": "text/javascript", "app.css": "text/css"}
UI_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; frame-src 'self' blob:; connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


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
        from common.telemetry import setup_telemetry

        setup_telemetry("orchestrator")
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

    # ------------------------------------------------------------- alerts (v1.1, 7.7)
    from collections import deque

    alerts: deque = deque(maxlen=200)

    @app.post("/alerts/webhook", include_in_schema=False)
    async def alert_webhook(
        request: Request, authorization: Annotated[str | None, Header()] = None
    ) -> dict:
        """Receiver for Alertmanager: every alert is logged (Loki) and kept for the UI."""
        token = os.environ.get("ALERT_WEBHOOK_TOKEN", "")
        given = (authorization or "").removeprefix("Bearer ").strip()
        if not token or not hmac.compare_digest(given.encode(), token.encode()):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing or wrong alert token")
        body = await request.json()
        for a in body.get("alerts", [])[:50]:
            labels, notes = a.get("labels", {}), a.get("annotations", {})
            item = {
                "alertname": str(labels.get("alertname", ""))[:100],
                "severity": str(labels.get("severity", ""))[:20],
                "service": str(labels.get("service") or labels.get("name") or "")[:100],
                "status": str(a.get("status", ""))[:20],
                "summary": str(notes.get("summary", ""))[:300],
                "runbook": str(notes.get("runbook", ""))[:200],
                "starts_at": str(a.get("startsAt", ""))[:40],
                "ends_at": str(a.get("endsAt", ""))[:40],
                "received_at": now_iso(),
            }
            alerts.appendleft(item)
            log.warning("alert.received", extra={k: v for k, v in item.items() if v})
        return {"received": len(body.get("alerts", []))}

    @app.get("/alerts", dependencies=auth)
    def list_alerts(limit: Annotated[int, Query(ge=1, le=200)] = 50) -> dict:
        """Recent alert notifications (newest first) and the ones still firing."""
        latest: dict = {}
        for a in reversed(alerts):
            latest[(a["alertname"], a["service"])] = a
        firing = [a for a in latest.values() if a["status"] == "firing"]
        return {"alerts": list(alerts)[:limit], "firing": firing}

    @app.get("/ready")
    async def ready(o: Orch) -> JSONResponse:
        """Dependencies answer: Cosmos DB (memory), each agent, github-mcp."""
        from common.readiness import cosmos_check, health_check, run_checks

        s = o.deps.settings
        checks = {"cosmos_db": cosmos_check(s), "github_mcp": health_check(s.github_mcp_url)}
        if s.a2a_enabled:
            for name, url in {
                "scanner_agent": s.scanner_a2a_url,
                "validator_agent": s.validator_a2a_url,
                "report_agent": s.report_a2a_url,
                "report_validator_agent": s.report_validator_a2a_url,
                "pr_gate_agent": s.prgate_a2a_url,
            }.items():
                checks[name] = health_check(url)
        ok, results = await run_checks(checks)
        return JSONResponse(
            {"status": "ready" if ok else "not_ready", "checks": results},
            status_code=200 if ok else 503,
        )

    # ------------------------------------------------------------- demo UI (Phase 14)

    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse("/ui/")

    @app.get("/ui", include_in_schema=False)
    def ui_redirect() -> RedirectResponse:
        return RedirectResponse("/ui/")

    @app.get("/ui/", include_in_schema=False)
    def ui_page() -> FileResponse:
        """Static page: holds no data; it calls the API with the token the user enters."""
        return FileResponse(
            os.path.join(UI_DIR, "index.html"),
            media_type="text/html",
            headers={"Content-Security-Policy": UI_CSP, "Cache-Control": "no-cache"},
        )

    @app.get("/ui/{name}", include_in_schema=False)
    def ui_asset(name: str) -> FileResponse:
        if name not in UI_FILES:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
        return FileResponse(
            os.path.join(UI_DIR, name),
            media_type=UI_FILES[name],
            headers={"Cache-Control": "no-cache"},
        )

    @app.get("/info", dependencies=auth)
    def info(o: Orch) -> dict:
        s = o.deps.settings
        return {
            "allow_local": os.environ.get("ORCHESTRATOR_ALLOW_LOCAL") == "1",
            "gate_scope": s.gate_scope,
            "model": s.chat_deployment,
            "scanner_prompt_version": s.scanner_prompt_version,
            "rag_top_k": s.rag_top_k,
            "scan_groups": s.scan_groups,
            "max_tokens_per_scan": s.max_tokens_per_scan,
            "agents_via": o.deps.agents.mode,
            "override_reviewers": [r.strip() for r in s.override_reviewers.split(",") if r.strip()],
            "grafana_url": os.environ.get("GRAFANA_PUBLIC_URL", "http://localhost:3000/"),
        }

    @app.get("/scans", dependencies=auth)
    async def list_scans(o: Orch, limit: Annotated[int, Query(ge=1, le=100)] = 30) -> dict:
        return {"scans": await o.recent(limit)}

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

    @app.post("/scans/{scan_id}/feedback", status_code=status.HTTP_201_CREATED, dependencies=auth)
    async def add_feedback(scan_id: ScanId, req: FeedbackRequest, o: Orch) -> dict:
        """Record a developer decision for one finding of this scan (memory, Phase 7): the
        next scan of the same repository lists it as suppressed."""
        from services.code_validator_agent.memory import FeedbackDecision, FeedbackEntry

        info = await o.status(scan_id)
        if info is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown scan")
        repo = info["memory_repo"]
        match = [r for r in o.deps.memory.findings(repo) if r.finding.id == req.finding_id]
        if not match:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND, f"no finding {req.finding_id!r} in {repo}"
            )
        from common.telemetry import record_feedback

        record_feedback(req.decision)
        entry = o.deps.memory.add_feedback(
            FeedbackEntry(
                repo=repo,
                decision=FeedbackDecision(req.decision),
                fingerprint=match[0].fingerprint,
                reason=req.reason.strip(),
                user=req.user.strip(),
            )
        )
        return entry.model_dump(mode="json")

    @app.get("/memory/feedback", dependencies=auth)
    async def list_feedback(
        o: Orch, repo: Annotated[str, Query(min_length=1, max_length=200)]
    ) -> dict:
        entries = o.deps.memory.entries(repo)
        return {"repo": repo, "feedback": [e.model_dump(mode="json") for e in entries]}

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


def _served_app():
    """The ASGI app uvicorn serves: telemetry is set up first so server spans continue
    the caller's trace (GitHub webhook, UI)."""
    from common.telemetry import instrument_asgi, setup_telemetry

    setup_telemetry("orchestrator")
    return instrument_asgi(create_app())


app = _served_app()
