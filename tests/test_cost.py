"""Phase 13: token accounting and the per-scan token budget."""

from __future__ import annotations

import asyncio

import pytest
from langchain_core.messages import AIMessage
from langgraph.checkpoint.memory import InMemorySaver

from services.agents.gateway import LocalAgents
from services.agents.skills import Runtime
from services.memory.store import InMemoryMemory
from services.orchestrator.graph import Deps, build_graph, tokens_used, usage_totals
from services.orchestrator.service import Orchestrator
from services.orchestrator.storage import LocalReportStore
from services.scanner_agent.toolbox import Budget, BudgetExceeded
from tests.test_orchestrator import FILES, Model, Toolbox, settings, static_payload


def test_budget_records_usage_and_stops_at_the_token_limit():
    budget = Budget(max_tool_calls=10, seconds=60, max_tokens=100)
    budget.spend_llm_call()
    budget.record_usage(
        AIMessage(
            content="",
            usage_metadata={"input_tokens": 80, "output_tokens": 30, "total_tokens": 110},
        )
    )
    assert budget.tokens == 110
    assert budget.usage() == {
        "input_tokens": 80,
        "output_tokens": 30,
        "llm_calls": 1,
        "tool_calls": 0,
    }
    with pytest.raises(BudgetExceeded, match="token budget"):
        budget.spend_llm_call()
    budget.record_usage(object())  # messages without usage are ignored


def test_usage_totals_from_trace():
    state = {
        "trace": [
            {"usage": {"input_tokens": 10, "output_tokens": 5, "llm_calls": 1}},
            {"usage": {}},
            {"agent": "x"},
        ]
    }
    assert tokens_used(state) == 15
    assert usage_totals(state) == {
        "input_tokens": 10,
        "output_tokens": 5,
        "llm_calls": 1,
        "tool_calls": 0,
    }


class CountingModel(Model):
    """The orchestrator test model, reporting 600 tokens per call."""

    def bind_tools(self, tools, tool_choice=None):
        inner = super().bind_tools(tools, tool_choice)

        class Bound:
            async def ainvoke(self, messages):
                ai = await inner.ainvoke(messages)
                ai.usage_metadata = {"input_tokens": 500, "output_tokens": 100, "total_tokens": 600}
                return ai

        return Bound()


def make(tmp_path, make_finding, max_tokens):
    memory = InMemoryMemory()
    payload = static_payload(make_finding)

    async def factory():
        return Toolbox(FILES, payload)

    st = settings(max_tokens_per_scan=max_tokens)
    model = CountingModel()
    rt = Runtime(
        settings=st,
        model_factory=lambda: model,
        memory_factory=lambda: memory,
        toolbox_factory=factory,
    )
    deps = Deps(
        agents=LocalAgents.shared(rt),
        memory=memory,
        reports=LocalReportStore(tmp_path / "r"),
        settings=st,
    )
    return Orchestrator(build_graph(deps, InMemorySaver()), deps)


async def run(orch):
    scan_id = await orch.start(source={"local": "x"}, repo="seeded")
    await orch.wait(scan_id)
    return await orch.status(scan_id)


def test_scan_reports_token_usage(tmp_path, make_finding):
    st = asyncio.run(run(make(tmp_path, make_finding, 1_000_000)))
    assert st["status"] == "completed"
    assert st["usage"]["input_tokens"] > 0 and st["usage"]["llm_calls"] > 0
    assert st["usage"]["input_tokens"] == 5 * st["usage"]["output_tokens"]


def test_scan_fails_closed_when_token_budget_runs_out(tmp_path, make_finding):
    st = asyncio.run(run(make(tmp_path, make_finding, 1_000)))
    assert st["status"] == "failed"
    assert any("token budget" in e for e in st["errors"])
