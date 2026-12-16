"""LangChain chat model for the Azure OpenAI chat deployment.

Uses the Azure OpenAI v1 endpoint, so no api-version is needed. Authentication is Entra
ID (managed identity or az login) unless AOAI_API_KEY is set (local .env, or a Key Vault
reference in Azure). No key is ever written in code.
"""

from __future__ import annotations

import time
from typing import Any
from uuid import UUID

from langchain_core.callbacks import BaseCallbackHandler

from common import telemetry
from common.config import Settings, get_settings
from common.errors import classify
from common.logging import get_logger
from rag.azure_clients import COGNITIVE_SCOPE, ConfigError, _credential, openai_base_url


def chat_model(settings: Settings | None = None, *, temperature: float = 0.0):
    from langchain_openai import ChatOpenAI

    s = settings or get_settings()
    if not s.aoai_endpoint:
        raise ConfigError("AOAI_ENDPOINT is not set")
    if s.aoai_api_key is not None and s.aoai_api_key.get_secret_value():
        api_key = s.aoai_api_key
    else:
        from azure.identity import get_bearer_token_provider

        api_key = get_bearer_token_provider(_credential(), COGNITIVE_SCOPE)
    return ChatOpenAI(
        model=s.chat_deployment,
        base_url=openai_base_url(s.aoai_endpoint),
        api_key=api_key,
        temperature=temperature,
        timeout=120,
        max_retries=3,
        callbacks=[LLMTelemetry(s.chat_deployment)],
    )


log = get_logger(__name__)


class LLMTelemetry(BaseCallbackHandler):
    """Per model call: an ``llm.call`` span, latency, tokens, estimated cost and error
    code (metrics and one log line). Never records prompt or completion text."""

    run_inline = True  # called in the caller's context, so spans nest under the agent step

    def __init__(self, deployment: str):
        self.deployment = deployment
        self._open: dict[UUID, tuple[float, Any]] = {}

    def on_chat_model_start(self, serialized, messages, *, run_id: UUID, **kwargs) -> None:
        span = telemetry.tracer().start_span("llm.call")  # child of the current agent step
        span.set_attribute("cg.deployment", self.deployment)
        span.set_attribute("cg.agent", telemetry.service_name())
        self._open[run_id] = (time.monotonic(), span)

    def _finish(self, run_id: UUID, tokens_in: int, tokens_out: int, error: str | None) -> None:
        from opentelemetry.trace import Status, StatusCode

        started, span = self._open.pop(run_id, (time.monotonic(), None))
        ms = (time.monotonic() - started) * 1000
        agent = telemetry.service_name()
        telemetry.record_llm(
            deployment=self.deployment,
            agent=agent,
            ms=ms,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            error=error,
        )
        if span is not None:
            span.set_attribute("cg.tokens_in", tokens_in)
            span.set_attribute("cg.tokens_out", tokens_out)
            if error:
                span.set_status(Status(StatusCode.ERROR, error))
                span.set_attribute("cg.error_code", error)
            span.end()
        log.info(
            "llm.call",
            extra={
                "agent": agent,
                "deployment": self.deployment,
                "duration_ms": round(ms),
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "outcome": error or "ok",
            },
        )

    def on_llm_end(self, response, *, run_id: UUID, **kwargs) -> None:
        tin = tout = 0
        usage = (response.llm_output or {}).get("token_usage") or {}
        if usage:
            tin, tout = int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0))
        else:
            for gens in response.generations:
                for g in gens:
                    meta = getattr(getattr(g, "message", None), "usage_metadata", None) or {}
                    tin += int(meta.get("input_tokens", 0))
                    tout += int(meta.get("output_tokens", 0))
        self._finish(run_id, tin, tout, None)

    def on_llm_error(self, error: BaseException, *, run_id: UUID, **kwargs) -> None:
        code = classify(error)
        mapped = {
            "LLM_RATE_LIMIT": "429",
            "LLM_TIMEOUT": "timeout",
            "LLM_CONTENT_FILTER": "content_filter",
        }.get(str(code), str(code).lower())
        self._finish(run_id, 0, 0, mapped)
