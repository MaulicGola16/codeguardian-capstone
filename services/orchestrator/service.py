"""Runs scan graphs in the background and reports their status from the checkpointer.

Each scan is a LangGraph thread (thread_id = scan id). Status always comes from the
checkpointed state, so it is correct after a restart; ``resume_unfinished`` continues
runs that were interrupted mid-way (but not those waiting for a human decision).
"""

from __future__ import annotations

import asyncio
import time
import uuid
from contextlib import aclosing

from langgraph.types import Command

from common.logging import get_logger
from services.memory.models import now
from services.orchestrator.graph import Deps, usage_totals

log = get_logger(__name__)


def config_for(scan_id: str) -> dict:
    return {"configurable": {"thread_id": scan_id}}


class Orchestrator:
    def __init__(self, graph, deps: Deps):
        self.graph = graph
        self.deps = deps
        self._tasks: dict[str, asyncio.Task] = {}

    async def start(
        self,
        *,
        source: dict,
        repo: str,
        mode: str = "full",
        files: list[str] | None = None,
        pr: dict | None = None,
        fault: str | None = None,
        scan_id: str | None = None,
        diff: str | None = None,
        memory_repo: str | None = None,
    ) -> str:
        scan_id = scan_id or f"scan-{uuid.uuid4().hex[:12]}"
        state = {
            "scan_id": scan_id,
            "repo": repo,
            "mode": mode,
            "source": source,
            "files": files,
            "pr": pr,
            "fault": fault,
            "diff": diff,
            "memory_repo": memory_repo or repo,
            "started_at": now(),
            "deadline": time.time() + self.deps.settings.scan_timeout_seconds,
            "status": "running",
            "retry_count": 0,
            "errors": [],
        }
        self._launch(scan_id, state)
        return scan_id

    def _launch(self, scan_id: str, payload) -> None:
        from common import telemetry

        if isinstance(payload, dict):
            pr = payload.get("pr") or {}
            name = "pr.run" if payload.get("mode") == "pr" else "scan.run"
            attrs = {
                "scan_id": scan_id,
                "repository": payload.get("memory_repo") or payload.get("repo"),
                "mode": payload.get("mode"),
                "pr_number": pr.get("number"),
                "ref": (payload.get("source") or {}).get("ref"),
            }
        else:  # a resumed run (human review answer, or restart)
            name, attrs = "scan.resume", {"scan_id": scan_id}

        async def run() -> None:
            with telemetry.span(name, **attrs):
                try:
                    await self.graph.ainvoke(payload, config_for(scan_id))
                except Exception:  # noqa: BLE001 - recorded in the checkpoint; logged here
                    log.exception("graph run crashed", extra={"scan_id": scan_id})

        self._tasks[scan_id] = asyncio.create_task(run())

    async def wait(self, scan_id: str) -> None:
        task = self._tasks.get(scan_id)
        if task:
            await task

    async def exists(self, scan_id: str) -> bool:
        snap = await self.graph.aget_state(config_for(scan_id))
        return bool(snap and snap.values)

    def running(self, scan_id: str) -> bool:
        task = self._tasks.get(scan_id)
        return bool(task and not task.done())

    async def status(self, scan_id: str) -> dict | None:
        snap = await self.graph.aget_state(config_for(scan_id))
        if not snap or not snap.values:
            return None
        v = snap.values
        waiting = tuple(snap.next) == ("human_review",)
        status = "awaiting_review" if waiting else v.get("status", "running")
        if snap.next and not waiting and not self.running(scan_id):
            status = "interrupted"  # process restarted mid-run; resume_unfinished picks it up
        report = v.get("report_draft") or {}
        return {
            "scan_id": scan_id,
            "repo": v.get("repo"),
            "mode": v.get("mode"),
            "status": status,
            "next": list(snap.next),
            "started_at": v.get("started_at"),
            "scan_complete": v.get("scan_complete"),
            "files_reviewed": sum(len(g["files"]) for g in v.get("group_reports", [])),
            "parallel_groups": len(v.get("group_reports", [])),
            "security_events": [
                e for g in v.get("group_reports", []) for e in g.get("security_events", [])
            ],
            "validation": v.get("validation"),
            "report_status": v.get("report_status"),
            "report_defects": [d for d in v.get("report_defects", []) if d["level"] == "error"],
            "retry_count": v.get("retry_count", 0),
            "summary": report.get("summary"),
            "decision": v.get("decision"),
            "report_uri": v.get("report_uri"),
            "errors": v.get("errors", []),
            "trace": v.get("trace", []),
            "usage": usage_totals(v),
            "pr": v.get("pr"),
            "source": v.get("source"),
            "files": v.get("files"),
            "memory_repo": v.get("memory_repo") or v.get("repo"),
        }

    async def recent(self, limit: int = 30) -> list[dict]:
        """The latest scans, newest first, from the checkpointer (one thread per scan)."""
        saver = self.graph.checkpointer
        threads: list[str] = []
        # Collect ids first and close the listing before reading any state: the SQLite
        # saver holds its lock while listing (see resume_unfinished).
        async with aclosing(saver.alist(None)) as listing:
            async for item in listing:
                thread = item.config["configurable"]["thread_id"]
                if thread not in threads:
                    threads.append(thread)
                    if len(threads) >= limit:
                        break
        out = []
        for thread in threads:
            st = await self.status(thread)
            if st is None:
                continue
            decision = st.get("decision") or {}
            out.append(
                {
                    "scan_id": thread,
                    "repo": st["repo"],
                    "mode": st["mode"],
                    "status": st["status"],
                    "started_at": st["started_at"],
                    "decision": decision.get("decision"),
                    "override": bool(decision.get("override")),
                    "summary": st.get("summary"),
                    "pr": st.get("pr"),
                }
            )
        out.sort(key=lambda r: r["started_at"] or "", reverse=True)
        return out

    async def review(self, scan_id: str, decision: dict) -> bool:
        """Record a human decision and resume a run paused before human_review."""
        snap = await self.graph.aget_state(config_for(scan_id))
        if not snap or tuple(snap.next) != ("human_review",):
            return False
        self._launch(scan_id, Command(resume=decision))
        return True

    async def resume_unfinished(self, saver) -> list[str]:
        """After a restart: continue runs whose last checkpoint is mid-graph."""
        # Collect thread ids first: the SQLite saver holds its lock while listing, so
        # reading a state inside the loop would wait on that lock forever.
        threads: list[str] = []
        async for item in saver.alist(None):
            thread = item.config["configurable"]["thread_id"]
            if thread not in threads:
                threads.append(thread)
        resumed = []
        for thread in threads:
            snap = await self.graph.aget_state(config_for(thread))
            if snap.next and tuple(snap.next) != ("human_review",):
                self._launch(thread, None)
                resumed.append(thread)
        return resumed
