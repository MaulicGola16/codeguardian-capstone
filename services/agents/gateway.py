"""How the Orchestrator calls agents.

``LocalAgents`` runs skills in-process (tests, single-process development).
``A2AAgents`` discovers each agent's card, checks it offers the skill, sends a task with
a signed token and the scan id as correlation id, and reads the ``result`` artifact.
Timeouts and connection failures are retried once (A2A_RETRIES), then the call fails and
the workflow fails closed. A task the agent itself failed is not retried.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

import httpx

from common.a2a_auth import issue_token
from common.logging import get_logger, scan_id_var
from common.telemetry import record_agent_usage
from services.agents.cards import JSON
from services.agents.skills import SKILLS, Runtime

log = get_logger(__name__)
SLOW_SKILLS = {"plan_scan", "scan_files", "scan_diff", "validate_findings"}


class AgentCallError(RuntimeError):
    """An agent could not be reached, timed out or failed the task."""


@dataclass
class Hop:
    agent: str
    skill: str
    task_id: str | None
    status: str
    ms: int
    attempts: int = 1
    error: str | None = None

    def as_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v is not None}


class AgentGateway(Protocol):
    mode: str

    async def call(
        self, agent: str, skill: str, payload: dict, scan_id: str
    ) -> tuple[dict, Hop]: ...


@dataclass
class LocalAgents:
    """Skills called directly. One runtime per agent (or the same for all)."""

    runtime_for: Callable[[str], Runtime]
    mode: str = "local"
    _runtimes: dict[str, Runtime] = field(default_factory=dict)

    @classmethod
    def shared(cls, runtime: Runtime) -> LocalAgents:
        return cls(lambda _agent: runtime)

    async def call(self, agent: str, skill: str, payload: dict, scan_id: str) -> tuple[dict, Hop]:
        if agent not in self._runtimes:
            self._runtimes[agent] = self.runtime_for(agent)
        from common import telemetry
        from common.errors import classify

        started = time.monotonic()
        token = scan_id_var.set(scan_id)
        try:
            with telemetry.span(
                telemetry.SKILL_SPANS.get(skill, f"agent.{skill}"),
                agent=agent,
                step=skill,
                scan_id=scan_id,
            ):
                result = await SKILLS[agent][skill](
                    json.loads(json.dumps(payload)), self._runtimes[agent]
                )
        except Exception as exc:
            code = classify(exc)
            telemetry.record_error(code, agent)
            raise AgentCallError(
                f"[{code}] {agent}.{skill} failed: {type(exc).__name__}: {exc}"
            ) from exc
        finally:
            scan_id_var.reset(token)
        record_agent_usage(agent, skill, result.get("usage"))
        return result, Hop(
            agent, skill, None, "completed", round((time.monotonic() - started) * 1000)
        )


class _SignedToken(httpx.Auth):
    """Adds a fresh signed token (audience = the agent) to every request."""

    def __init__(self, secret: str, agent: str, issuer: str):
        self.secret, self.agent, self.issuer = secret, agent, issuer

    def auth_flow(self, request):
        token = issue_token(
            self.secret, issuer=self.issuer, audience=self.agent, scan_id=scan_id_var.get()
        )
        request.headers["Authorization"] = f"Bearer {token}"
        yield request


class A2AAgents:
    mode = "a2a"

    def __init__(
        self,
        urls: dict[str, str],
        secret: str,
        *,
        timeout: float = 180,
        retries: int = 1,
        issuer: str = "orchestrator",
        transports: dict[str, httpx.AsyncBaseTransport] | None = None,
    ):
        self.urls = urls
        self.secret = secret
        self.timeout = timeout
        self.retries = retries
        self.issuer = issuer
        self._transports = transports or {}
        self._clients: dict[str, tuple] = {}

    async def _client(self, agent: str):
        if agent not in self._clients:
            from a2a.client import ClientConfig
            from a2a.client.client_factory import ClientFactory

            if agent not in self.urls or not self.urls[agent]:
                raise AgentCallError(f"no A2A URL configured for {agent}")
            http = httpx.AsyncClient(
                base_url=self.urls[agent],
                timeout=httpx.Timeout(self.timeout * 3, connect=10),
                auth=_SignedToken(self.secret, agent, self.issuer),
                transport=self._transports.get(agent),
            )
            from a2a.client.card_resolver import A2ACardResolver

            card = await A2ACardResolver(http, self.urls[agent]).get_agent_card()  # discovery
            client = ClientFactory(ClientConfig(streaming=False, httpx_client=http)).create(card)
            self._clients[agent] = (client, http, {s.id for s in card.skills})
        return self._clients[agent]

    async def _forget(self, agent: str) -> None:
        entry = self._clients.pop(agent, None)
        if entry:
            await entry[1].aclose()

    async def _send(self, agent: str, skill: str, payload: dict, scan_id: str) -> tuple[dict, str]:
        from a2a import types as T

        client, _, skills = await self._client(agent)
        if skill not in skills:
            raise AgentCallError(f"{agent} does not offer skill {skill!r} (card: {sorted(skills)})")
        message = T.Message(
            message_id=uuid.uuid4().hex,
            context_id=scan_id,
            role=T.Role.ROLE_USER,
            parts=[T.Part(text=json.dumps(payload), media_type=JSON)],
        )
        message.metadata.update({"skill": skill, "scan_id": scan_id})
        request = T.SendMessageRequest(message=message)
        request.metadata.update({"skill": skill, "scan_id": scan_id})
        task = None
        async for response in client.send_message(request):
            if response.HasField("task"):
                task = response.task
        if task is None:
            raise AgentCallError(f"{agent}.{skill}: no task in the response")
        state = T.TaskState.Name(task.status.state)
        if state == "TASK_STATE_COMPLETED":
            for artifact in task.artifacts:
                if artifact.name == "result":
                    return json.loads(artifact.parts[0].text), task.id
            raise AgentCallError(f"{agent}.{skill}: completed without a result artifact")
        detail = ""
        if task.status.HasField("message") and task.status.message.parts:
            detail = task.status.message.parts[0].text
        raise _TaskFailed(f"{agent}.{skill} task {task.id} ended {state}: {detail[:500]}")

    async def call(self, agent: str, skill: str, payload: dict, scan_id: str) -> tuple[dict, Hop]:
        token = scan_id_var.set(scan_id)
        started = time.monotonic()
        limit = self.timeout * (3 if skill in SLOW_SKILLS else 1)
        last_error = ""
        try:
            for attempt in range(1, self.retries + 2):
                try:
                    result, task_id = await asyncio.wait_for(
                        self._send(agent, skill, payload, scan_id), timeout=limit
                    )
                    ms = round((time.monotonic() - started) * 1000)
                    log.info(
                        "a2a call",
                        extra={
                            "agent": agent,
                            "skill": skill,
                            "task_id": task_id,
                            "ms": ms,
                            "attempts": attempt,
                            "scan_id": scan_id,
                        },
                    )
                    return result, Hop(agent, skill, task_id, "completed", ms, attempt)
                except _TaskFailed as exc:
                    raise AgentCallError(str(exc)) from exc
                except AgentCallError:
                    raise
                except Exception as exc:  # noqa: BLE001 - timeouts, refused connections, ...
                    last_error = f"{type(exc).__name__}: {str(exc)[:200]}"
                    log.warning(
                        "a2a call failed",
                        extra={
                            "agent": agent,
                            "skill": skill,
                            "attempt": attempt,
                            "error": last_error,
                        },
                    )
                    await self._forget(agent)
                    if attempt <= self.retries:
                        from common.telemetry import record_retry

                        record_retry("a2a", "A2A_UNREACHABLE")
                        await asyncio.sleep(2 ** (attempt - 1))  # exponential backoff
            raise AgentCallError(
                f"[A2A_UNREACHABLE] {agent}.{skill} unreachable after {self.retries + 1} "
                f"attempt(s): {last_error}"
            )
        finally:
            scan_id_var.reset(token)

    async def aclose(self) -> None:
        for agent in list(self._clients):
            await self._forget(agent)


class _TaskFailed(RuntimeError):
    pass


def gateway_from_settings(settings) -> AgentGateway:
    s = settings
    if not s.a2a_enabled:
        from services.agents.runtime import runtime_for

        return LocalAgents(lambda agent: runtime_for(agent, s))
    if not s.a2a_shared_secret:
        raise RuntimeError("A2A_ENABLED needs A2A_SHARED_SECRET")
    return A2AAgents(
        {
            "scanner-agent": s.scanner_a2a_url,
            "validator-agent": s.validator_a2a_url,
            "report-agent": s.report_a2a_url,
            "report-validator-agent": s.report_validator_a2a_url,
            "pr-gate-agent": s.prgate_a2a_url,
        },
        s.a2a_shared_secret.get_secret_value(),
        timeout=s.a2a_timeout_seconds,
        retries=s.a2a_retries,
    )
