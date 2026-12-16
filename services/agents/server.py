"""One agent as an A2A service (FastAPI + the A2A Python SDK).

- ``GET /.well-known/agent-card.json``  the agent card (public, no token)
- ``POST /``                            A2A JSON-RPC (SendMessage, GetTask, ...)
- ``GET /health``

A task's message carries the skill and the scan id (correlation id) in its metadata and
the input as one JSON text part; the result comes back as a JSON artifact named
``result``. Every call except the card and health check needs a signed internal token
for this agent from an allowed caller (see common/a2a_auth.py).
"""

from __future__ import annotations

import json
import os
import time

from a2a import types as T
from a2a.helpers.proto_helpers import new_task
from a2a.server.agent_execution.agent_executor import AgentExecutor
from a2a.server.request_handlers import DefaultRequestHandlerV2
from a2a.server.routes import (
    add_a2a_routes_to_fastapi,
    create_agent_card_routes,
    create_jsonrpc_routes,
)
from a2a.server.tasks.inmemory_task_store import InMemoryTaskStore
from a2a.server.tasks.task_updater import TaskUpdater
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from common import telemetry
from common.a2a_auth import TokenError, verify_token
from common.errors import classify
from common.logging import get_logger, scan_id_var
from common.telemetry import record_agent_usage
from services.agents.cards import JSON, agent_card
from services.agents.skills import SKILLS, Runtime

log = get_logger(__name__)
PUBLIC_PATHS = {"/.well-known/agent-card.json", "/health", "/ready"}


def json_part(data: dict) -> T.Part:
    return T.Part(text=json.dumps(data), media_type=JSON)


def read_json(parts) -> dict:
    for part in parts:
        if part.HasField("text") and part.text:
            return json.loads(part.text)
    raise ValueError("message has no JSON part")


class SkillExecutor(AgentExecutor):
    def __init__(self, agent: str, runtime: Runtime):
        self.agent = agent
        self.skills = SKILLS[agent]
        self.runtime = runtime

    async def execute(self, context, event_queue) -> None:
        meta = dict(context.metadata or {})
        skill = str(meta.get("skill", ""))
        scan_id = str(meta.get("scan_id") or context.context_id or "")
        token = scan_id_var.set(scan_id or None)
        if not context.current_task:
            await event_queue.enqueue_event(
                new_task(
                    context.task_id,
                    context.context_id,
                    T.TaskState.TASK_STATE_SUBMITTED,
                    history=[context.message],
                )
            )
        updater = TaskUpdater(event_queue, context.task_id, context.context_id)
        started = time.monotonic()
        log.info(
            "a2a task received",
            extra={
                "agent": self.agent,
                "skill": skill,
                "task_id": context.task_id,
                "hop": "in",
                "scan_id": scan_id,
            },
        )
        span_cm = telemetry.span(
            telemetry.SKILL_SPANS.get(skill, f"agent.{skill}"),
            agent=self.agent,
            step=skill,
            scan_id=scan_id,
            task_id=context.task_id,
        )
        sp = span_cm.__enter__()
        try:
            if skill not in self.skills:
                raise ValueError(
                    f"unknown skill {skill!r}; this agent offers {sorted(self.skills)}"
                )
            await updater.start_work()
            result = await self.skills[skill](read_json(context.message.parts), self.runtime)
            await updater.add_artifact([json_part(result)], name="result")
            record_agent_usage(self.agent, skill, result.get("usage"))
            await updater.complete()
            log.info(
                "a2a task completed",
                extra={
                    "agent": self.agent,
                    "skill": skill,
                    "task_id": context.task_id,
                    "hop": "out",
                    "scan_id": scan_id,
                    "ms": round((time.monotonic() - started) * 1000),
                },
            )
        except Exception as exc:  # noqa: BLE001 - reported to the caller as a failed task
            code = classify(exc)
            sp.record_exception(exc)
            sp.set_attribute("cg.error_code", str(code))
            telemetry.record_error(code, self.agent)
            record_agent_usage(self.agent, skill, None, ok=False)
            log.exception(
                "a2a task failed",
                extra={
                    "agent": self.agent,
                    "skill": skill,
                    "step": skill,
                    "task_id": context.task_id,
                    "scan_id": scan_id,
                    "error_code": str(code),
                },
            )
            error = {"error": f"[{code}] {type(exc).__name__}: {str(exc)[:500]}"}
            await updater.failed(updater.new_agent_message([json_part(error)]))
        finally:
            span_cm.__exit__(None, None, None)
            scan_id_var.reset(token)

    async def cancel(self, context, event_queue) -> None:
        await TaskUpdater(event_queue, context.task_id, context.context_id).cancel()


def create_agent_app(
    agent: str,
    runtime: Runtime,
    *,
    public_url: str,
    secret: str | None,
    allowed_callers: set[str] | None = None,
) -> FastAPI:
    """Build the FastAPI app for one agent. With no secret every call is refused, unless
    A2A_ALLOW_UNAUTHENTICATED=1 is set (local experiments only)."""
    card = agent_card(agent, public_url)
    handler = DefaultRequestHandlerV2(
        agent_executor=SkillExecutor(agent, runtime),
        task_store=InMemoryTaskStore(),
        agent_card=card,
    )
    app = FastAPI(title=agent, version=card.version)
    callers = allowed_callers or {"orchestrator"}
    open_access = os.environ.get("A2A_ALLOW_UNAUTHENTICATED") == "1"

    @app.middleware("http")
    async def authenticate(request: Request, call_next):
        if request.url.path in PUBLIC_PATHS or (open_access and not secret):
            return await call_next(request)
        header = request.headers.get("authorization", "")
        try:
            if not secret:
                raise TokenError("this agent has no A2A_SHARED_SECRET configured")
            if not header.startswith("Bearer "):
                raise TokenError("missing bearer token")
            claims = verify_token(header[7:], secret, audience=agent, allowed_issuers=callers)
        except TokenError as exc:
            log.warning("a2a call refused", extra={"agent": agent, "reason": str(exc)})
            return JSONResponse({"error": str(exc)}, status_code=401)
        request.state.caller = claims["iss"]
        return await call_next(request)

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "agent": agent}

    @app.get("/ready")
    async def ready() -> JSONResponse:
        """Dependencies answer (Azure OpenAI, AI Search, MCP servers, Cosmos DB)."""
        from common.config import get_settings
        from common.readiness import agent_checks, run_checks

        ok, checks = await run_checks(agent_checks(agent, get_settings()))
        return JSONResponse(
            {"status": "ready" if ok else "not_ready", "agent": agent, "checks": checks},
            status_code=200 if ok else 503,
        )

    add_a2a_routes_to_fastapi(
        app,
        agent_card_routes=create_agent_card_routes(card),
        jsonrpc_routes=create_jsonrpc_routes(handler, rpc_url="/"),
    )
    return app
