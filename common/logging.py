"""Structured JSON logging with secret masking and a scan correlation id.

Every log line is one JSON object (schema: project document v1.1, section 7.4): ts,
level, service, event, trace_id and, when known, scan_id, agent, step, tool,
duration_ms, tokens_in/out and error_code. Promtail ships the lines to Loki, where
trace_id links each line to its trace in Tempo. Messages and string fields are
secret-masked; source code and prompts are never logged.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from collections.abc import Callable
from contextvars import ContextVar
from datetime import UTC, datetime

scan_id_var: ContextVar[str | None] = ContextVar("scan_id", default=None)

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]] = [
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL
        ),
        "[PRIVATE KEY REDACTED]",
    ),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "gh*_****"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "github_pat_****"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AKIA****"),
    (re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/-]+=*"), r"\1****"),
    (
        # name = "value" / name: value. An unquoted value is masked only when it does not
        # look like code (os.environ[...], get_token(), settings.key stay readable).
        re.compile(
            r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|token)\w*\s*[=:]\s*)"
            r"(?:(['\"])[^'\"\s]+\2"
            r"|(?!(?-i:[a-z_][a-z0-9_]{0,30}\.[a-z_]))[^'\"\s,;()\[\]{}]+(?![\w(\[.{]))"
        ),
        lambda m: (
            f"{m.group(1)}{m.group(2)}****{m.group(2)}" if m.group(2) else f"{m.group(1)}****"
        ),
    ),
]

_STANDARD_ATTRS = set(logging.LogRecord("", 0, "", 0, "", None, None).__dict__) | {
    "message",
    "asctime",
    "taskName",
}


def mask_secrets(text: str) -> str:
    """Replace anything that looks like a credential. Used for logs and reports."""
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        message = mask_secrets(record.getMessage())
        payload: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "service": os.environ.get("OTEL_SERVICE_NAME", "codeguardian"),
            "event": message,
            "logger": record.name,
            "message": message,
        }
        trace_id, span_id = _trace_ids()
        if trace_id:
            payload["trace_id"], payload["span_id"] = trace_id, span_id
        scan_id = getattr(record, "scan_id", None) or scan_id_var.get()
        if scan_id:
            payload["scan_id"] = scan_id
        for key, value in record.__dict__.items():
            if key in _STANDARD_ATTRS or key == "scan_id" or key in payload:
                continue
            payload[key] = mask_secrets(value) if isinstance(value, str) else value
        if record.exc_info:
            payload["exception"] = mask_secrets(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def _trace_ids() -> tuple[str | None, str | None]:
    try:
        from opentelemetry import trace

        ctx = trace.get_current_span().get_span_context()
    except Exception:  # noqa: BLE001 - logging must never fail
        return None, None
    if not ctx.is_valid:
        return None, None
    return format(ctx.trace_id, "032x"), format(ctx.span_id, "016x")


NOISY_LOGGERS = ("azure", "httpx", "httpcore", "openai", "mcp.client")


class McpSessionCloseFilter(logging.Filter):
    """Drop the MCP SDK's ERROR for a normally closed session.

    When a client ends its session (DELETE /mcp), the server's standalone SSE writer
    finds its stream closed and logs "Error in standalone SSE writer" with
    anyio.ClosedResourceError. Nothing failed; left in, it floods the ERROR log panel.
    Any other exception from that writer is still logged.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if record.name != "mcp.server.streamable_http" or not record.exc_info:
            return True
        exc = record.exc_info[1]
        if type(exc).__name__ != "ClosedResourceError":
            return True
        return not record.getMessage().startswith("Error in standalone SSE writer")


def configure_logging(level: str = "INFO") -> None:
    """Send JSON lines to stdout, which Container Apps forwards to Log Analytics."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(McpSessionCloseFilter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    # SDK request logs are noise at INFO (and can include request details).
    for noisy in NOISY_LOGGERS:
        logging.getLogger(noisy).setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
