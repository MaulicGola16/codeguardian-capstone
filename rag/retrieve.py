"""Hybrid retrieval over the security knowledge index.

``retrieve(query, language, k)`` runs keyword (BM25) and vector search together in Azure
AI Search; the service fuses both rankings with Reciprocal Rank Fusion. Each passage
comes back with its source, URL, heading and CWE/OWASP ids so agents can cite it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from rag.azure_clients import AzureOpenAIEmbedder, Embedder, search_client

DEFAULT_K = 5
MAX_K = 10
SELECT = [
    "id",
    "content",
    "title",
    "heading",
    "source",
    "url",
    "doc_path",
    "doc_type",
    "topic",
    "language",
    "cwe_id",
    "owasp_id",
    "mandatory",
    "rule_id",
    "severity_hint",
]

_LANGUAGE = re.compile(r"^[a-z][a-z0-9+#.-]{0,30}$")
_CWE = re.compile(r"^CWE-\d{1,5}$")
_DOC_TYPES = {"owasp", "cwe", "language", "org", "fix"}
_LANGUAGE_ALIASES = {
    "py": "python",
    "js": "javascript",
    "ts": "javascript",
    "typescript": "javascript",
    "node": "javascript",
    "nodejs": "javascript",
}


@dataclass(frozen=True)
class Passage:
    content: str
    title: str
    heading: str
    source: str
    url: str
    doc_path: str
    doc_type: str
    language: str
    cwe_ids: tuple[str, ...]
    owasp_ids: tuple[str, ...]
    mandatory: bool
    rule_id: str
    severity_hint: str
    score: float

    @property
    def citation(self) -> str:
        """Short reference to put in a finding explanation."""
        ref = f"{self.source}: {self.heading}"
        return f"{ref} ({self.url})" if self.url.startswith("http") else ref

    @classmethod
    def from_result(cls, doc: dict) -> Passage:
        return cls(
            content=doc.get("content") or "",
            title=doc.get("title") or "",
            heading=doc.get("heading") or "",
            source=doc.get("source") or "",
            url=doc.get("url") or "",
            doc_path=doc.get("doc_path") or "",
            doc_type=doc.get("doc_type") or "",
            language=doc.get("language") or "any",
            cwe_ids=tuple(doc.get("cwe_id") or ()),
            owasp_ids=tuple(doc.get("owasp_id") or ()),
            mandatory=bool(doc.get("mandatory")),
            rule_id=doc.get("rule_id") or "",
            severity_hint=doc.get("severity_hint") or "",
            score=float(doc.get("@search.score") or 0.0),
        )


def normalise_language(language: str | None) -> str | None:
    if language is None or not language.strip() or language.strip().lower() == "any":
        return None
    lang = language.strip().lower()
    lang = _LANGUAGE_ALIASES.get(lang, lang)
    if not _LANGUAGE.match(lang):
        raise ValueError(f"invalid language {language!r}")
    return lang


def build_filter(
    language: str | None = None,
    cwe_id: str | None = None,
    doc_type: str | None = None,
) -> str | None:
    """OData filter. Values are validated first, so no input reaches the filter unchecked.

    A language filter keeps language-neutral passages (language 'any') as well.
    """
    clauses: list[str] = []
    lang = normalise_language(language)
    if lang:
        clauses.append(f"(language eq '{lang}' or language eq 'any')")
    if cwe_id:
        cwe = cwe_id.strip().upper()
        if not _CWE.match(cwe):
            raise ValueError(f"invalid cwe_id {cwe_id!r}")
        clauses.append(f"cwe_id/any(c: c eq '{cwe}')")
    if doc_type:
        if doc_type not in _DOC_TYPES:
            raise ValueError(f"doc_type must be one of {sorted(_DOC_TYPES)}")
        clauses.append(f"doc_type eq '{doc_type}'")
    return " and ".join(clauses) or None


class Retriever:
    def __init__(self, client, embedder: Embedder):
        self._client = client
        self._embedder = embedder

    def retrieve(
        self,
        query: str,
        language: str | None = None,
        k: int = DEFAULT_K,
        *,
        cwe_id: str | None = None,
        doc_type: str | None = None,
    ) -> list[Passage]:
        query = (query or "").strip()
        if not query:
            raise ValueError("query must not be empty")
        query = query[:1000]
        k = max(1, min(int(k), MAX_K))
        from azure.search.documents.models import VectorizedQuery

        vector = self._embedder.embed([query])[0]
        results = self._client.search(
            search_text=query,
            vector_queries=[
                VectorizedQuery(
                    vector=vector, k_nearest_neighbors=max(k, 10), fields="content_vector"
                )
            ],
            filter=build_filter(language, cwe_id, doc_type),
            select=SELECT,
            top=k,
        )
        return [Passage.from_result(doc) for doc in results][:k]


@lru_cache(maxsize=1)
def default_retriever() -> Retriever:
    return Retriever(search_client(), AzureOpenAIEmbedder())


def retrieve(query: str, language: str | None = None, k: int = DEFAULT_K) -> list[Passage]:
    """Hybrid search over the knowledge base using the configured Azure resources."""
    return default_retriever().retrieve(query, language, k)
