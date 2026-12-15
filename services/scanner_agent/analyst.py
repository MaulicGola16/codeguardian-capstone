"""LLM review of one file: a bounded tool-use loop that ends in structured output.

The model may read other files, search the repository and query the knowledge base for
up to ``max_rounds`` turns; it must finish by calling ``SubmitFindings``, whose arguments
are validated against the CandidateFinding schema. On the last turn only SubmitFindings
is offered, so the loop always ends with structured findings or an error.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field, ValidationError

from common.models import Finding
from rag.tool import format_passages
from services.scanner_agent.evidence import Rejection, to_finding
from services.scanner_agent.planner import RankedFile
from services.scanner_agent.prompts import (
    FILE_PROMPT,
    SUBMIT_TOOL,
    SubmitFindings,
    escape_untrusted,
    system_prompt,
)
from services.scanner_agent.toolbox import BudgetExceeded, Toolbox

MAX_READ_SPAN = 200


@dataclass
class FileAnalysis:
    path: str
    findings: list[Finding] = field(default_factory=list)
    rejected: list[Rejection] = field(default_factory=list)
    rounds: int = 0
    tool_calls: int = 0
    error: str | None = None


class _ReadArgs(BaseModel):
    path: str = Field(description="File path relative to the repository root")
    start: int = Field(default=1, ge=1)
    end: int = Field(default=120, ge=1)


class _SearchArgs(BaseModel):
    query: str = Field(min_length=1, max_length=200)
    regex: bool = False


class _KnowledgeArgs(BaseModel):
    query: str = Field(min_length=3, max_length=500)
    language: str | None = None


def build_tools(
    toolbox: Toolbox, repo: str, rag_top_k: int = 4, deny: tuple[str, ...] | None = None
) -> list[StructuredTool]:
    """LLM-facing tools. The repository is fixed by code; the model cannot switch it, and
    files on the deny-list (secrets, keys, customer data) are never returned to it."""
    from common.denylist import configured, is_denied

    deny = configured() if deny is None else deny

    async def read_file(path: str, start: int = 1, end: int = 120) -> str:
        if is_denied(path, deny):
            return (
                f"Refused: {path} is on the deny-list (secrets, keys or customer data); its "
                "content is never sent to the model. Static analysers still scan it."
            )
        end = min(max(end, start), start + MAX_READ_SPAN - 1)
        text = await toolbox.read_file(repo, path, start, end)
        return f'<untrusted_file path="{path}">\n{escape_untrusted(text)}\n</untrusted_file>'

    async def search_code(query: str, regex: bool = False) -> str:
        hits = [
            h
            for h in await toolbox.search_code(repo, query, regex)
            if not is_denied(h["file"], deny)
        ]
        if not hits:
            return "No matches."
        lines = [f"{h['file']}:{h['line']}: {h['text']}" for h in hits[:30]]
        return (
            "<untrusted_search_results>\n"
            + escape_untrusted("\n".join(lines))
            + ("\n</untrusted_search_results>")
        )

    async def security_knowledge_search(query: str, language: str | None = None) -> str:
        return format_passages(await toolbox.knowledge_search(query, language, rag_top_k))

    tools = [
        StructuredTool.from_function(
            coroutine=read_file,
            name="read_file",
            description="Read numbered lines start..end (max 200) of a repository file.",
            args_schema=_ReadArgs,
        ),
        StructuredTool.from_function(
            coroutine=search_code,
            name="search_code",
            description="Search the repository for a literal string, or a regex if regex=true.",
            args_schema=_SearchArgs,
        ),
        StructuredTool.from_function(
            coroutine=security_knowledge_search,
            name="security_knowledge_search",
            description=(
                "Search OWASP/CWE/secure-coding guidance, organisation standards and fix "
                "patterns. Returns numbered passages with sources to cite."
            ),
            args_schema=_KnowledgeArgs,
        ),
    ]
    return tools if rag_top_k > 0 else tools[:2]  # rag_top_k=0: no knowledge tool


def numbered(lines: list[str], first: int = 1) -> str:
    return "\n".join(f"{n}: {line}" for n, line in enumerate(lines, first))


def static_summary(findings: list[Finding]) -> str:
    if not findings:
        return "(none)"
    return "\n".join(
        f"- lines {f.start_line}-{f.end_line}: [{f.category.value}/{f.severity.value}] "
        f"{f.title} ({f.source or 'static'}{', ' + f.cwe if f.cwe else ''})"
        for f in sorted(findings, key=lambda f: f.start_line)
    )


class LLMAnalyst:
    def __init__(
        self,
        model,
        toolbox: Toolbox,
        repo: str,
        *,
        max_rounds: int = 4,
        prompt_version: str = "v2",
        rag_top_k: int = 4,
    ):
        self._model = model
        self._toolbox = toolbox
        self._repo = repo
        self._max_rounds = max_rounds
        self._system = system_prompt(prompt_version, rag=rag_top_k > 0)
        self._tools = build_tools(toolbox, repo, rag_top_k)
        self._by_name = {t.name: t for t in self._tools}
        self._explore = model.bind_tools([*self._tools, SubmitFindings], tool_choice="required")
        self._submit_only = model.bind_tools([SubmitFindings], tool_choice=SUBMIT_TOOL)

    async def analyse(
        self,
        target: RankedFile,
        file_lines: list[str],
        static: list[Finding],
        *,
        truncated: bool = False,
    ) -> FileAnalysis:
        result = FileAnalysis(path=target.path)
        prompt = FILE_PROMPT.format(
            repo=self._repo,
            path=target.path,
            language=target.language,
            truncation=(
                f"Note: only the first {len(file_lines)} lines are shown (file too long).\n"
                if truncated
                else ""
            ),
            static=static_summary(static),
            numbered=escape_untrusted(numbered(file_lines)),
        )
        messages = [SystemMessage(self._system), HumanMessage(prompt)]
        submitted: SubmitFindings | None = None
        validation_retries = 1
        force_submit = False

        # max_rounds exploring turns, one final submit turn, plus one turn per retry
        total_rounds = self._max_rounds + 1 + validation_retries
        for round_no in range(total_rounds):
            runner = (
                self._submit_only if force_submit or round_no >= self._max_rounds else self._explore
            )
            self._toolbox.budget.spend_llm_call()
            ai = await runner.ainvoke(messages)
            self._toolbox.budget.record_usage(ai)
            result.rounds += 1
            messages.append(ai)
            calls = list(getattr(ai, "tool_calls", None) or [])
            submit = next((c for c in calls if c["name"] == SUBMIT_TOOL), None)
            if submit is not None:
                try:
                    submitted = SubmitFindings.model_validate(submit["args"])
                    break
                except ValidationError as exc:
                    if validation_retries == 0:
                        result.error = f"invalid SubmitFindings arguments: {exc.errors()[0]['msg']}"
                        return result
                    validation_retries -= 1
                    for c in calls:
                        messages.append(
                            ToolMessage(
                                content=(
                                    f"Invalid arguments: {exc.errors()[:3]}. Fix and resubmit."
                                    if c is submit
                                    else "Not run: resubmit findings first."
                                ),
                                tool_call_id=c["id"],
                            )
                        )
                    force_submit = True
                    continue
            if not calls:
                messages.append(HumanMessage("Call SubmitFindings now with your findings."))
                force_submit = True
                continue
            for call in calls:
                messages.append(await self._run_tool(call, result))
                if result.error == "budget":
                    force_submit = True
        if submitted is None:
            result.error = (
                result.error
                if result.error not in (None, "budget")
                else ("model did not submit findings")
            )
            return result
        if result.error == "budget":
            result.error = None

        for candidate in submitted.findings:
            outcome = to_finding(candidate, target.path, file_lines)
            if isinstance(outcome, Rejection):
                result.rejected.append(outcome)
            else:
                result.findings.append(outcome)
        return result

    async def _run_tool(self, call: dict, result: FileAnalysis) -> ToolMessage:
        tool = self._by_name.get(call["name"])
        if tool is None:
            content = f"Unknown tool {call['name']!r}. Available: {sorted(self._by_name)}."
        else:
            try:
                result.tool_calls += 1
                content = await tool.ainvoke(call["args"])
            except BudgetExceeded as exc:
                result.error = "budget"
                content = f"Tool budget exhausted ({exc}). Submit your findings now."
            except Exception as exc:  # noqa: BLE001 - tool errors go back to the model
                content = f"Tool error: {str(exc)[:300]}"
        if not isinstance(content, str):
            content = json.dumps(content, default=str)[:8000]
        return ToolMessage(content=content[:12000], tool_call_id=call["id"])
