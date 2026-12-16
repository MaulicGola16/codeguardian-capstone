"""Error taxonomy (project document v1.1, section 7.9).

Every failure that reaches a log line, a metric, a span or a run record carries one of
these codes, so dashboards, alerts and the runbook can talk about the same thing.
``classify`` maps an exception (or the text of an error that crossed an A2A hop) to a
code; ``CodedError`` lets code raise with an explicit one.
"""

from __future__ import annotations

from enum import StrEnum


class ErrorCode(StrEnum):
    LLM_RATE_LIMIT = "LLM_RATE_LIMIT"
    LLM_TIMEOUT = "LLM_TIMEOUT"
    LLM_CONTENT_FILTER = "LLM_CONTENT_FILTER"
    LLM_ERROR = "LLM_ERROR"
    TOOL_TIMEOUT = "TOOL_TIMEOUT"
    TOOL_ERROR = "TOOL_ERROR"
    A2A_UNREACHABLE = "A2A_UNREACHABLE"
    A2A_AUTH = "A2A_AUTH"
    GITHUB_API_ERROR = "GITHUB_API_ERROR"
    WEBHOOK_BAD_SIGNATURE = "WEBHOOK_BAD_SIGNATURE"
    VALIDATION_FAILED = "VALIDATION_FAILED"
    SCAN_TIMEOUT = "SCAN_TIMEOUT"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    CONFIG_ERROR = "CONFIG_ERROR"
    INTERNAL_ERROR = "INTERNAL_ERROR"


# Codes worth retrying with backoff (section 7.9, "Retry?" column).
TRANSIENT = {
    ErrorCode.LLM_RATE_LIMIT,
    ErrorCode.LLM_TIMEOUT,
    ErrorCode.TOOL_TIMEOUT,
    ErrorCode.A2A_UNREACHABLE,
    ErrorCode.GITHUB_API_ERROR,
}


class CodedError(RuntimeError):
    """An error that already knows its code."""

    def __init__(self, code: ErrorCode, message: str):
        super().__init__(message)
        self.code = code


# Ordered: the first match wins. Each entry: code, substrings of "TypeName: message".
_RULES: list[tuple[ErrorCode, tuple[str, ...]]] = [
    (
        ErrorCode.CONFIG_ERROR,
        (
            "ConfigError",
            "DeploymentNotFound",
            "is not set",
            "NotFoundError",
            "AuthenticationError",  # Azure OpenAI 401: wrong or expired key
            "invalid subscription key",
            "PermissionDeniedError",
        ),
    ),
    (ErrorCode.LLM_RATE_LIMIT, ("RateLimitError", "429", "rate limit", "Too Many Requests")),
    (ErrorCode.LLM_CONTENT_FILTER, ("content_filter", "ContentFilter", "content management")),
    (ErrorCode.LLM_TIMEOUT, ("APITimeoutError", "openai.APITimeout", "Request timed out")),
    (ErrorCode.BUDGET_EXCEEDED, ("BudgetExceeded", "token budget", "budget:")),
    (ErrorCode.SCAN_TIMEOUT, ("time budget exceeded", "SCAN_TIMEOUT")),
    (ErrorCode.A2A_AUTH, ("TokenError", "401", "Unauthorized", "token rejected")),
    (
        ErrorCode.A2A_UNREACHABLE,
        ("unreachable", "ConnectError", "no A2A URL", "Connection refused"),
    ),
    (ErrorCode.VALIDATION_FAILED, ("report rejected", "invalid verdicts", "VALIDATION_FAILED")),
    (ErrorCode.GITHUB_API_ERROR, ("GitHubError", "GitHub API", "github")),
    (ErrorCode.TOOL_TIMEOUT, ("TimeoutError", "timed out", "Timeout")),
    (ErrorCode.TOOL_ERROR, ("ToolError", "ToolException", "McpError", "tool")),
    (ErrorCode.LLM_ERROR, ("openai", "APIError", "APIConnectionError", "model did not")),
]


def classify(error: BaseException | str | None) -> ErrorCode:
    """The taxonomy code for an exception or an error message (A2A hops pass text)."""
    if error is None:
        return ErrorCode.INTERNAL_ERROR
    if isinstance(error, CodedError):
        return error.code
    if isinstance(error, BaseException):
        cause = error.__cause__
        if isinstance(cause, CodedError):
            return cause.code
        text = f"{type(error).__name__}: {error}"
        if cause is not None:
            text += f" | {type(cause).__name__}: {cause}"
    else:
        text = str(error)
        for code in ErrorCode:  # a code already in the text wins (e.g. "[A2A_UNREACHABLE]")
            if f"[{code}]" in text:
                return code
    lower = text.lower()
    for code, needles in _RULES:
        if any(n.lower() in lower for n in needles):
            return code
    return ErrorCode.INTERNAL_ERROR


__all__ = ["TRANSIENT", "CodedError", "ErrorCode", "classify"]
