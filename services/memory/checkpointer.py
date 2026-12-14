"""LangGraph checkpointer: short-term (working) memory that survives restarts.

Each scan or PR runs as one LangGraph thread (``thread_id`` = scan or PR id). After every
step LangGraph saves the state here, so a restarted process resumes the thread from its
last completed step instead of starting over. Locally (and in a single replica) this is
a SQLite file; Phase 12 mounts it on an Azure Files share for Container Apps.
"""

from __future__ import annotations

from contextlib import asynccontextmanager, contextmanager
from pathlib import Path

DEFAULT_PATH = Path(".state/checkpoints.sqlite")


@contextmanager
def sqlite_checkpointer(path: Path | str = DEFAULT_PATH):
    from langgraph.checkpoint.sqlite import SqliteSaver

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with SqliteSaver.from_conn_string(str(path)) as saver:
        yield saver


@asynccontextmanager
async def async_sqlite_checkpointer(path: Path | str = DEFAULT_PATH):
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    async with AsyncSqliteSaver.from_conn_string(str(path)) as saver:
        yield saver
