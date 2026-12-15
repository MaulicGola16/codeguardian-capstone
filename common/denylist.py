"""Files whose content is never sent to the model (security section: sensitive source).

Secrets, keys and customer-data files are still scanned by the static analysers
(Gitleaks finds the secret in `.env`), but no part of them goes into an LLM prompt: the
scanner does not review them, its read and search tools refuse them, and the Code
Validation Agent confirms findings in them by evidence only.

Patterns are globs on the repository-relative path ("/" separated); a pattern without
"/" also matches the file name in any folder. Override with LLM_DENY_PATTERNS
(comma-separated); an empty value turns the deny-list off.
"""

from __future__ import annotations

from fnmatch import fnmatchcase
from pathlib import PurePosixPath

DEFAULT_PATTERNS = (
    # secrets and keys
    ".env",
    ".env.*",
    "*.env",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.kdbx",
    "id_rsa*",
    "id_ecdsa*",
    "id_ed25519*",
    ".netrc",
    ".pypirc",
    "credentials*",
    "*/secrets/*",
    # customer and personal data
    "*/customer_data/*",
    "*/customers/*",
    "*/pii/*",
    "*.csv",
    "*.tsv",
    "*.xlsx",
    "*.parquet",
    "*.sqlite",
    "*.sqlite3",
    "*.db",
)


def parse_patterns(value: str | None) -> tuple[str, ...]:
    """Patterns from a comma-separated setting; None means the defaults."""
    if value is None:
        return DEFAULT_PATTERNS
    return tuple(p.strip() for p in value.split(",") if p.strip())


def configured() -> tuple[str, ...]:
    """The patterns in effect (LLM_DENY_PATTERNS, or the defaults)."""
    from common.config import get_settings

    return parse_patterns(get_settings().llm_deny_patterns)


def is_denied(path: str, patterns: tuple[str, ...] | None = None) -> bool:
    patterns = configured() if patterns is None else patterns
    p = PurePosixPath(path.replace("\\", "/").lstrip("/"))
    full, name = str(p), p.name
    for pattern in patterns:
        if "/" in pattern:
            # "*/secrets/*" also matches a top-level "secrets/x" and nested folders
            if fnmatchcase(full, pattern) or fnmatchcase("/" + full, pattern):
                return True
            folder = pattern.strip("*/")
            if folder and folder in p.parts[:-1]:
                return True
        elif fnmatchcase(name, pattern):
            return True
    return False


__all__ = ["DEFAULT_PATTERNS", "configured", "is_denied", "parse_patterns"]
