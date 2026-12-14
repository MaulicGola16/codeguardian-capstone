"""Load the knowledge documents and split them into chunks.

Each Markdown file in rag/data starts with a front-matter block::

    ---
    title: ...
    source: ...
    url: ...
    doc_type: owasp | cwe | language | org | fix
    topic: ...
    language: python | javascript | any
    cwe_id: CWE-89,CWE-78        (optional)
    owasp_id: A03:2021           (optional)
    mandatory: true | false      (optional)
    ---

Every level-2 heading (``## ...``) starts a section. A section may override the
document's metadata with a comment on the line after its heading::

    <!-- meta: cwe_id=CWE-89; owasp_id=A03:2021; severity_hint=critical -->

One section becomes one chunk: section-level chunks for OWASP and language guides, one
chunk per weakness for CWE, one per rule for organisation standards and one per
before/after pair for remediation patterns. A section longer than ``max_tokens`` is split
into overlapping windows, each keeping the heading so it stays readable on its own.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"

DOC_TYPES = {"owasp", "cwe", "language", "org", "fix"}
LIST_FIELDS = {"cwe_id", "owasp_id"}
META_KEYS = {
    "title",
    "source",
    "url",
    "doc_type",
    "topic",
    "language",
    "cwe_id",
    "owasp_id",
    "mandatory",
    "rule_id",
    "severity_hint",
}

DEFAULT_MAX_TOKENS = 800
DEFAULT_OVERLAP = 0.12  # 10-15 percent, per the project guide

_FRONT_MATTER = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.DOTALL)
_SECTION_META = re.compile(r"^\s*<!--\s*meta:(.*?)-->\s*$", re.MULTILINE)
_CWE = re.compile(r"^CWE-\d+$")
_OWASP = re.compile(r"^A(0[1-9]|10):20\d\d$")


class DocumentError(ValueError):
    """A knowledge document is malformed."""


@dataclass(frozen=True)
class Chunk:
    """One unit stored in the search index."""

    id: str
    content: str
    title: str
    heading: str
    source: str
    url: str
    doc_path: str
    doc_type: str
    topic: str
    language: str
    cwe_id: list[str] = field(default_factory=list)
    owasp_id: list[str] = field(default_factory=list)
    mandatory: bool = False
    rule_id: str = ""
    severity_hint: str = ""
    chunk_index: int = 0

    def to_document(self, vector: list[float] | None = None) -> dict:
        """The Azure AI Search document for this chunk."""
        doc = {
            "id": self.id,
            "content": self.content,
            "title": self.title,
            "heading": self.heading,
            "source": self.source,
            "url": self.url,
            "doc_path": self.doc_path,
            "doc_type": self.doc_type,
            "topic": self.topic,
            "language": self.language,
            "cwe_id": list(self.cwe_id),
            "owasp_id": list(self.owasp_id),
            "mandatory": self.mandatory,
            "rule_id": self.rule_id,
            "severity_hint": self.severity_hint,
        }
        if vector is not None:
            doc["content_vector"] = vector
        return doc


# --------------------------------------------------------------------------- tokens


@lru_cache(maxsize=1)
def _encoding():
    try:
        import tiktoken

        return tiktoken.get_encoding("cl100k_base")  # tokenizer of text-embedding-3-*
    except Exception:  # noqa: BLE001  - offline or not installed: fall back to an estimate
        return None


def count_tokens(text: str) -> int:
    enc = _encoding()
    return len(enc.encode(text)) if enc else max(1, len(text) // 4)


def _tail(text: str, tokens: int) -> str:
    """The last `tokens` tokens of text (used as overlap when a paragraph is too long)."""
    enc = _encoding()
    if enc is None:
        return text[-tokens * 4 :]
    return enc.decode(enc.encode(text)[-tokens:]).lstrip()


def _split_tokens(text: str, max_tokens: int, overlap_tokens: int) -> list[str]:
    """Split text into windows of at most max_tokens that overlap by overlap_tokens.

    Windows break on paragraph boundaries where possible so code samples stay whole.
    """
    paragraphs = [p for p in re.split(r"\n\s*\n", text) if p.strip()]
    windows: list[list[str]] = []
    current: list[str] = []
    for para in paragraphs:
        if current and count_tokens("\n\n".join([*current, para])) > max_tokens:
            windows.append(current)
            # carry trailing paragraphs into the next window as overlap
            carry: list[str] = []
            for prev in reversed(current):
                if count_tokens("\n\n".join([prev, *carry])) > overlap_tokens:
                    break
                carry.insert(0, prev)
            if not carry and overlap_tokens > 0:
                carry = [_tail(current[-1], overlap_tokens)]
            current = carry
        current.append(para)
    if current:
        windows.append(current)

    out: list[str] = []
    for window in windows:
        piece = "\n\n".join(window)
        if count_tokens(piece) <= max_tokens:
            out.append(piece)
            continue
        # a single paragraph longer than the limit: fall back to raw token windows
        enc = _encoding()
        if enc is None:
            size, step = max_tokens * 4, (max_tokens - overlap_tokens) * 4
            out.extend(piece[i : i + size] for i in range(0, len(piece), step))
        else:
            ids = enc.encode(piece)
            step = max(1, max_tokens - overlap_tokens)
            out.extend(enc.decode(ids[i : i + max_tokens]) for i in range(0, len(ids), step))
    return out


# --------------------------------------------------------------------------- parsing


def _parse_pairs(text: str, sep: str, line_sep: str) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for raw in text.split(line_sep):
        if not raw.strip():
            continue
        if sep not in raw:
            raise DocumentError(f"expected 'key{sep}value', got {raw.strip()!r}")
        key, value = raw.split(sep, 1)
        key = key.strip()
        if key not in META_KEYS:
            raise DocumentError(f"unknown metadata key {key!r}")
        pairs[key] = value.strip()
    return pairs


def _normalise_meta(meta: dict[str, str], where: str) -> dict:
    out: dict = {}
    for key, value in meta.items():
        if key in LIST_FIELDS:
            items = [v.strip() for v in value.split(",") if v.strip()]
            if key == "cwe_id":
                items = [v.upper() for v in items]
                bad = [v for v in items if not _CWE.match(v)]
            else:
                bad = [v for v in items if not _OWASP.match(v)]
            if bad:
                raise DocumentError(f"{where}: invalid {key} {bad}")
            out[key] = items
        elif key == "mandatory":
            if value.lower() not in {"true", "false"}:
                raise DocumentError(f"{where}: mandatory must be true or false")
            out[key] = value.lower() == "true"
        elif key == "language":
            out[key] = value.lower()
        else:
            out[key] = value
    return out


def _chunk_id(doc_path: str, heading: str, index: int) -> str:
    raw = f"{doc_path}#{heading}#{index}".encode()
    return hashlib.sha256(raw).hexdigest()[:32]


def parse_document(
    text: str,
    doc_path: str,
    *,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    overlap: float = DEFAULT_OVERLAP,
) -> list[Chunk]:
    """Parse one Markdown knowledge document into chunks."""
    text = text.replace("\r\n", "\n")
    match = _FRONT_MATTER.match(text)
    if not match:
        raise DocumentError(f"{doc_path}: missing front matter")
    doc_meta = _normalise_meta(_parse_pairs(match.group(1), ":", "\n"), doc_path)
    for required in ("title", "source", "doc_type"):
        if not doc_meta.get(required):
            raise DocumentError(f"{doc_path}: front matter needs {required!r}")
    if doc_meta["doc_type"] not in DOC_TYPES:
        raise DocumentError(f"{doc_path}: doc_type must be one of {sorted(DOC_TYPES)}")
    body = text[match.end() :]

    # split on level-2 headings; text before the first one is the document intro
    parts = re.split(r"^## +(.+?)\s*$", body, flags=re.MULTILINE)
    sections = list(zip(parts[1::2], parts[2::2], strict=True))
    if not sections:
        intro = re.sub(r"^# .*$", "", parts[0], flags=re.MULTILINE).strip()
        sections = [(doc_meta["title"], intro)] if intro else []

    overlap_tokens = int(max_tokens * overlap)
    chunks: list[Chunk] = []
    for heading, section_text in sections:
        meta = dict(doc_meta)
        for found in _SECTION_META.findall(section_text):
            meta.update(_normalise_meta(_parse_pairs(found, "=", ";"), f"{doc_path}#{heading}"))
        content = _SECTION_META.sub("", section_text).strip()
        if not content:
            continue
        header = f"{doc_meta['title']} > {heading}"
        pieces = _split_tokens(content, max_tokens - count_tokens(header) - 2, overlap_tokens)
        for i, piece in enumerate(pieces):
            chunks.append(
                Chunk(
                    id=_chunk_id(doc_path, heading, i),
                    content=f"{header}\n\n{piece}",
                    title=doc_meta["title"],
                    heading=heading,
                    source=meta.get("source", doc_meta["source"]),
                    url=meta.get("url", ""),
                    doc_path=doc_path,
                    doc_type=meta["doc_type"],
                    topic=meta.get("topic", ""),
                    language=meta.get("language", "any"),
                    cwe_id=meta.get("cwe_id", []),
                    owasp_id=meta.get("owasp_id", []),
                    mandatory=meta.get("mandatory", False),
                    rule_id=meta.get("rule_id", ""),
                    severity_hint=meta.get("severity_hint", ""),
                    chunk_index=i,
                )
            )
    return chunks


def load_chunks(
    data_dir: Path = DATA_DIR,
    *,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    overlap: float = DEFAULT_OVERLAP,
    on_file: Callable[[str, int], None] | None = None,
) -> list[Chunk]:
    """Chunk every Markdown document under data_dir (README/SOURCES files excluded)."""
    chunks: list[Chunk] = []
    for path in sorted(data_dir.rglob("*.md")):
        if path.name.upper() in {"README.MD", "SOURCES.MD"}:
            continue
        doc_path = path.relative_to(data_dir).with_suffix("").as_posix()
        file_chunks = parse_document(
            path.read_text(encoding="utf-8"), doc_path, max_tokens=max_tokens, overlap=overlap
        )
        if on_file:
            on_file(doc_path, len(file_chunks))
        chunks.extend(file_chunks)
    ids = [c.id for c in chunks]
    if len(ids) != len(set(ids)):
        raise DocumentError("duplicate chunk ids: two sections share a heading in one file")
    return chunks


def batched(items: list, size: int) -> Iterable[list]:
    for i in range(0, len(items), size):
        yield items[i : i + size]
