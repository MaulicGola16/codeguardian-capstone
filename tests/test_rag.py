"""Phase 4: knowledge documents, chunking, index schema, retrieval, tool and evaluation."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from evaluation import rag_eval
from rag import documents as docs
from rag.azure_clients import AzureOpenAIEmbedder, openai_base_url
from rag.index_schema import build_index
from rag.ingest import chunk_stats, ingest
from rag.retrieve import Passage, Retriever, build_filter, normalise_language
from rag.tool import TOOL_NAME, format_passages, make_security_knowledge_tool

DOC = """---
title: Test doc
source: Test source
url: https://example.org/doc
doc_type: owasp
topic: injection
language: any
cwe_id: CWE-89
---

# Test doc

Intro text.

## First section
<!-- meta: cwe_id=cwe-78,CWE-77; owasp_id=A03:2021; severity_hint=critical -->

Use argument lists.

## Second section

Parameterise queries.
"""


# ------------------------------------------------------------------ documents


def test_parse_document_sections_and_metadata():
    chunks = docs.parse_document(DOC, "owasp/test")
    assert [c.heading for c in chunks] == ["First section", "Second section"]
    first, second = chunks
    assert first.cwe_id == ["CWE-78", "CWE-77"]  # section override, upper-cased
    assert first.owasp_id == ["A03:2021"]
    assert first.severity_hint == "critical"
    assert second.cwe_id == ["CWE-89"]  # inherits the document value
    assert first.content.startswith("Test doc > First section\n\n")
    assert "<!--" not in first.content
    assert first.url == "https://example.org/doc"
    assert first.id != second.id and len(first.id) == 32


def test_chunk_ids_are_stable():
    assert [c.id for c in docs.parse_document(DOC, "a/b")] == [
        c.id for c in docs.parse_document(DOC, "a/b")
    ]


@pytest.mark.parametrize(
    ("bad", "message"),
    [
        ("no front matter\n## X\ntext", "front matter"),
        ("---\ntitle: t\nsource: s\ndoc_type: blog\n---\n## X\ny", "doc_type"),
        ("---\ntitle: t\nsource: s\ndoc_type: cwe\ncwe_id: 89\n---\n## X\ny", "invalid cwe_id"),
        ("---\ntitle: t\nsource: s\ndoc_type: cwe\nowner: me\n---\n## X\ny", "unknown metadata"),
        ("---\ntitle: t\nsource: s\ndoc_type: org\nmandatory: yes\n---\n## X\ny", "mandatory"),
        ("---\ntitle: t\ndoc_type: org\n---\n## X\ny", "source"),
    ],
)
def test_parse_document_rejects_bad_metadata(bad, message):
    with pytest.raises(docs.DocumentError, match=message):
        docs.parse_document(bad, "x/y")


def test_long_section_is_split_with_overlap_and_keeps_heading():
    paragraphs = "\n\n".join(f"Paragraph {i} " + "word " * 60 for i in range(12))
    text = f"---\ntitle: Long\nsource: s\ndoc_type: language\n---\n## Big\n\n{paragraphs}\n"
    chunks = docs.parse_document(text, "l/long", max_tokens=200, overlap=0.15)
    assert len(chunks) > 3
    assert all(docs.count_tokens(c.content) <= 200 for c in chunks)
    assert all(c.content.startswith("Long > Big") for c in chunks)
    assert [c.chunk_index for c in chunks] == list(range(len(chunks)))
    # consecutive windows overlap: the end of one window starts the next
    for a, b in zip(chunks, chunks[1:], strict=False):
        assert a.content[-40:].strip() in b.content


def test_knowledge_base_loads_and_covers_required_sources():
    chunks = docs.load_chunks()
    stats = chunk_stats(chunks)
    assert stats["chunks"] >= 80
    assert set(stats["by_doc_type"]) == {"owasp", "cwe", "language", "org", "fix"}
    assert stats["max_tokens"] <= docs.DEFAULT_MAX_TOKENS
    for c in chunks:
        assert c.source and c.heading and c.content
        assert c.language in {"any", "python", "javascript"}
    # every CWE planted in the seeded repo has a CWE entry
    cwe_entries = {cid for c in chunks if c.doc_type == "cwe" for cid in c.cwe_id}
    for cwe in ["CWE-89", "CWE-78", "CWE-798", "CWE-502", "CWE-328", "CWE-1395", "CWE-772"]:
        assert cwe in cwe_entries
    # organisation rules carry rule ids and a mandatory flag
    org = [c for c in chunks if c.doc_type == "org"]
    assert all(c.rule_id.startswith("ORG-") for c in org)
    assert any(c.mandatory for c in org) and any(not c.mandatory for c in org)


# ------------------------------------------------------------------ index and clients


def test_index_schema_has_required_fields():
    index = build_index("security-knowledge")
    fields = {f.name: f for f in index.fields}
    for name in [
        "id",
        "content",
        "content_vector",
        "source",
        "topic",
        "language",
        "cwe_id",
        "owasp_id",
        "mandatory",
    ]:
        assert name in fields
    assert fields["id"].key
    assert fields["content_vector"].vector_search_dimensions == 1536
    for name in ["cwe_id", "owasp_id", "language", "mandatory"]:
        assert fields[name].filterable
    assert fields["content"].searchable
    # list-valued metadata must be collections, or uploads fail with 'StartArray'
    assert fields["cwe_id"].type == "Collection(Edm.String)"
    assert fields["owasp_id"].type == "Collection(Edm.String)"
    assert fields["mandatory"].type == "Edm.Boolean"


def test_document_matches_schema():
    chunk = docs.parse_document(DOC, "owasp/test")[0]
    doc = chunk.to_document([0.1] * 3)
    names = {f.name for f in build_index("i").fields}
    assert set(doc) <= names


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://r.openai.azure.com",
        "https://r.openai.azure.com/",
        "https://r.openai.azure.com/openai/v1",
        "https://r.openai.azure.com/openai/v1/",
    ],
)
def test_openai_base_url(endpoint):
    assert openai_base_url(endpoint) == "https://r.openai.azure.com/openai/v1/"


def test_embedder_batches_and_keeps_order():
    calls, dims = [], []

    class FakeEmbeddings:
        def create(self, model, input, dimensions=None):
            calls.append((model, list(input)))
            dims.append(dimensions)
            data = [
                SimpleNamespace(index=i, embedding=[float(len(t))]) for i, t in enumerate(input)
            ]
            return SimpleNamespace(data=list(reversed(data)))

    client = SimpleNamespace(embeddings=FakeEmbeddings())
    embedder = AzureOpenAIEmbedder(client=client, deployment="emb", batch_size=2)
    assert embedder.embed(["a", "bb", "ccc"]) == [[1.0], [2.0], [3.0]]
    assert [len(batch) for _, batch in calls] == [2, 1]
    assert all(model == "emb" for model, _ in calls)
    assert dims == [1536, 1536]  # fixed size, so text-embedding-3-large fits the index too


# ------------------------------------------------------------------ ingest


class FakeEmbedder:
    def __init__(self):
        self.calls = 0

    def embed(self, texts):
        self.calls += 1
        return [[0.0, 1.0] for _ in texts]


class FakeIndexClient:
    def __init__(self, names=()):
        self.names = set(names)
        self.deleted = []
        self.created = []

    def list_index_names(self):
        return list(self.names)

    def delete_index(self, name):
        self.deleted.append(name)

    def create_or_update_index(self, index):
        self.created.append(index.name)


class FakeSearchClient:
    def __init__(self, existing=(), results=()):
        self.uploaded = []
        self.deleted = []
        self.existing = list(existing)
        self.results = list(results)
        self.search_kwargs = None

    def merge_or_upload_documents(self, documents):
        self.uploaded.extend(documents)
        return [SimpleNamespace(key=d["id"], succeeded=True) for d in documents]

    def delete_documents(self, documents):
        self.deleted.extend(d["id"] for d in documents)

    def search(self, **kwargs):
        if kwargs.get("search_text") == "*":
            return [{"id": i} for i in self.existing]
        self.search_kwargs = kwargs
        return list(self.results)


def test_ingest_uploads_and_removes_stale_chunks():
    chunks = docs.parse_document(DOC, "owasp/test")
    index_client = FakeIndexClient(names={"kb"})
    client = FakeSearchClient(existing=[chunks[0].id, "stale-1"])
    result = ingest(
        chunks,
        index_client=index_client,
        client=client,
        embedder=FakeEmbedder(),
        index_name="kb",
        recreate=True,
    )
    assert index_client.deleted == ["kb"] and index_client.created == ["kb"]
    assert result.uploaded == 2 and result.deleted == 1
    assert client.deleted == ["stale-1"]
    assert all(d["content_vector"] == [0.0, 1.0] for d in client.uploaded)


def test_ingest_raises_on_failed_upload():
    class Failing(FakeSearchClient):
        def merge_or_upload_documents(self, documents):
            return [SimpleNamespace(key=d["id"], succeeded=False) for d in documents]

    with pytest.raises(RuntimeError, match="upload failed"):
        ingest(
            docs.parse_document(DOC, "o/t"),
            index_client=FakeIndexClient(),
            client=Failing(),
            embedder=FakeEmbedder(),
            index_name="kb",
        )


# ------------------------------------------------------------------ retrieval


def _result(**overrides):
    doc = {
        "content": "Test doc > First section\n\nUse argument lists.",
        "title": "Test doc",
        "heading": "First section",
        "source": "Test source",
        "url": "https://example.org/doc",
        "doc_path": "owasp/test",
        "doc_type": "owasp",
        "language": "any",
        "cwe_id": ["CWE-78"],
        "owasp_id": ["A03:2021"],
        "mandatory": False,
        "rule_id": "",
        "severity_hint": "critical",
        "@search.score": 0.03,
    }
    doc.update(overrides)
    return doc


def test_build_filter():
    assert build_filter() is None
    assert build_filter("Python") == "(language eq 'python' or language eq 'any')"
    assert build_filter("py") == "(language eq 'python' or language eq 'any')"
    assert build_filter("any") is None
    combined = build_filter("javascript", "cwe-79", "fix")
    assert "cwe_id/any(c: c eq 'CWE-79')" in combined and "doc_type eq 'fix'" in combined


@pytest.mark.parametrize(
    "kwargs",
    [
        {"language": "python' or true or language eq '"},
        {"cwe_id": "CWE-89') or (1 eq 1"},
        {"doc_type": "blog"},
    ],
)
def test_build_filter_rejects_injection(kwargs):
    with pytest.raises(ValueError):
        build_filter(**kwargs)


def test_normalise_language_aliases():
    assert normalise_language("TS") == "javascript"
    assert normalise_language(None) is None


def test_retriever_runs_hybrid_query():
    client = FakeSearchClient(results=[_result(), _result(heading="Second")])
    passages = Retriever(client, FakeEmbedder()).retrieve("safe subprocess", "python", k=1)
    kw = client.search_kwargs
    assert kw["search_text"] == "safe subprocess"  # keyword half
    assert kw["vector_queries"][0].fields == "content_vector"  # vector half
    assert kw["top"] == 1
    assert kw["filter"] == "(language eq 'python' or language eq 'any')"
    assert len(passages) == 1
    p = passages[0]
    assert p.cwe_ids == ("CWE-78",) and p.score == 0.03
    assert p.citation == "Test source: First section (https://example.org/doc)"


def test_retriever_validates_input():
    r = Retriever(FakeSearchClient(), FakeEmbedder())
    with pytest.raises(ValueError):
        r.retrieve("   ")
    r.retrieve("x" * 5000, k=99)  # clipped, not rejected


def test_internal_urls_are_not_shown_as_links():
    p = Passage.from_result(_result(url="internal://standards/x", source="Org"))
    assert p.citation == "Org: First section"


# ------------------------------------------------------------------ tool


def test_tool_schema_and_output():
    client = FakeSearchClient(results=[_result(rule_id="ORG-SEC-03", mandatory=True)])
    tool = make_security_knowledge_tool(Retriever(client, FakeEmbedder()))
    assert tool.name == TOOL_NAME
    assert set(tool.args) == {"query", "language", "k"}
    out = tool.invoke({"query": "shell injection", "language": "python", "k": 2})
    assert out.startswith("[1] source: Test source: First section")
    assert "CWE-78" in out and "ORG-SEC-03 (mandatory)" in out
    assert "Use argument lists." in out


def test_tool_rejects_bad_arguments():
    tool = make_security_knowledge_tool(Retriever(FakeSearchClient(), FakeEmbedder()))
    with pytest.raises(Exception):  # noqa: B017 - pydantic validation error
        tool.invoke({"query": "sql", "k": 50})


def test_format_passages_empty_and_truncated():
    assert "No matching guidance" in format_passages([])
    long = Passage.from_result(_result(content="x" * 5000))
    assert format_passages([long]).endswith(" ...")


def test_module_level_tool_imports_without_azure():
    from rag.tool import security_knowledge_search

    assert security_knowledge_search.name == "security_knowledge_search"


# ------------------------------------------------------------------ evaluation


def _passage(doc_path, cwe=()):
    return Passage.from_result(_result(doc_path=doc_path, cwe_id=list(cwe)))


def test_rag_questions_file_is_valid():
    questions = rag_eval.load_questions()
    assert len(questions) == 10
    known = {c.doc_path for c in docs.load_chunks()}
    for q in questions:
        assert q.expected_docs and q.expected_docs <= known, q.id


def test_rag_eval_scoring():
    questions = rag_eval.load_questions()[:3]

    def search(query, language, k):
        if "SQL" in query:
            return [_passage("org/org-coding-standards"), _passage("cwe/cwe-selected", ["CWE-89"])]
        if "subprocess" in query:
            return [_passage("cwe/cwe-selected", ["CWE-89"])]  # right doc, wrong CWE
        return []

    results = rag_eval.evaluate(questions, search, k=5)
    assert [r.passed for r in results] == [True, False, False]
    assert results[0].hit_rank == 2
    report = rag_eval.format_report(results)
    assert "1/3 questions passed" in report and "NOT met" in report


def test_rag_eval_writes_results(tmp_path):
    q = rag_eval.load_questions()[0]
    result = rag_eval.QuestionResult(q, True, 1, "top", "hit", 5)
    out = tmp_path / "r.csv"
    rag_eval.write_results([result], out, 5)
    assert out.read_text(encoding="utf-8").splitlines()[1].startswith("RQ-01,")
