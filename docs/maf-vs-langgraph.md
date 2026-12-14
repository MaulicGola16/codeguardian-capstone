# Microsoft Agent Framework vs LangGraph in CodeGuardian AI

Phase 11B comparison. Both implementations call the **same agent skills** (scanner,
validator, report, PR gate), so the differences below come from the frameworks, not from
the agents.

Versions used (December 2026): LangGraph 1.3.3 (langgraph-checkpoint 4.3.2,
langgraph-checkpoint-sqlite 3.2.0); Microsoft Agent Framework agent-framework-core 1.27.0
with agent-framework-openai 1.18.2; model gpt-4.1-mini on Azure OpenAI.

| | LangGraph (`services/orchestrator`) | Microsoft Agent Framework (`services/maf`) |
|---|---|---|
| **What was built** | The production workflow: prepare, parallel scan branches, validate, report with retry loop, PR decision, human review, publish, fail | Sequential workflow (scan, validate, gate), concurrent workflow (security and quality scans in parallel), and the PR Gate as an MAF agent |
| **Lines of code** (no blanks, comments, docstrings) | graph 391 + state 47 + run service 115 = **553** | workflows 255 + PR gate agent 158 = **413** |
| **Programming model** | A state graph: nodes are functions over one shared `TypedDict` state; edges and routing functions decide the next node | A message graph: executors are classes with typed `@handler`s; each sends a typed message to the next; edges are built with `WorkflowBuilder` |
| **State** | One explicit state object; reducers (`operator.add`) merge parallel branches. Easy to inspect and checkpoint as a whole | Data travels in messages (dataclasses); shared state via `ctx.set_state` / `get_state`. Fan-in delivers the branch results together as a list |
| **Parallelism** | `Send` per file group (dynamic fan-out, any number of branches) | `add_fan_out_edges` / `add_fan_in_edges` (fixed branches declared up front) |
| **Conditional routing and retries** | First-class: conditional edges route to `build_report` again or to `fail`; a retry limit is a line of routing code | Switch-case and multi-selection edge groups exist; a retry loop has to be modelled with edges back to an executor and counters in state |
| **Human in the loop** | `interrupt()` pauses inside a node; `Command(resume=...)` continues it (used for the reviewer override) | `ctx.request_info(...)` pauses the workflow with a request event; the caller answers and the run continues. Tool calls can also require approval (`approval_mode`) |
| **Checkpointing** | Checkpointer per graph (SQLite here; Postgres and others available); a run is resumed by its thread id, even after a restart | `CheckpointStorage` per workflow (in-memory, file, Foundry checkpoint store); checkpoint after every superstep; resume from a checkpoint id |
| **Agents and tools** | LangChain chat models and tools; MCP tools through langchain-mcp-adapters | `Agent` with function tools (`@tool`) and native MCP tools (`MCPStreamableHTTPTool`, with allowed tools and approval modes) |
| **Observability** | JSON logs with the scan id (our code); LangSmith if enabled | OpenTelemetry built in (`agent_framework.observability`), exporting to Application Insights / Foundry tracing |
| **Deployment** | Any Python service (FastAPI + uvicorn here, Container Apps in Phase 12) | Any Python service; also hosted agents in Foundry, Azure Functions (durable agents) and A2A hosting |

## Results on the seeded repository (live, same skills)

| Run | Time | Defects found | False positives | Decision |
|---|---|---|---|---|
| LangGraph graph (3 parallel scan branches), Phase 8 | 127 s | 21 findings (not scored in that run) | — | block |
| MAF sequential workflow | 130 s | 20/24 | 1 | block |
| MAF concurrent workflow (security ∥ quality) | **78 s** | 21/24 | 0 | block |
| MAF PR Gate agent (dry run, 3 runs) | — | — | — | block every time; policy tool and both publishing tools called successfully every time |

The first concurrent MAF run had 9 false positives: calling each analyser separately
skipped the cross-tool de-duplication that `run_all_analysers` does. The merge executor
now de-duplicates the same way.

## Observations

- **Determinism needs code, in both.** The MAF PR Gate only behaved reliably once the
  policy tool took no arguments (inputs bound in code) and the result was checked in code:
  the decision must match the policy and every planned GitHub call must have succeeded.
  Passing findings through the model as JSON made it skip the tool or the publishing.
  LangGraph keeps the decision outside the LLM altogether (`decide_pr` is plain code).
- **LangGraph fits the governed workflow better** here: dynamic fan-out per file group,
  the bounded report retry loop, the human-review pause and resume-after-restart are each
  a few lines.
- **MAF is quicker for fixed topologies and tool-using agents**: the concurrent
  security/quality split is three builder calls, and native MCP tools with allow-lists
  and approval modes need no adapter.
- **Choice**: LangGraph stays the Orchestrator; MAF is used for the PR Gate agent track
  and is a good fit for Foundry-hosted agents (Phase 11A, Report Validation Agent).
