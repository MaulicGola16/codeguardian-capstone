"""Build or refresh the security-knowledge index.

    python -m rag.ingest --dry-run      # chunk only, print statistics
    python -m rag.ingest                # create/update the index, embed and upload
    python -m rag.ingest --recreate     # drop the index first (schema changes)

Chunk ids are stable hashes of file, heading and position, so re-running uploads changed
chunks in place and deletes chunks whose section no longer exists.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

from common.config import get_settings
from common.logging import configure_logging, get_logger
from rag.azure_clients import AzureOpenAIEmbedder, Embedder, search_client, search_index_client
from rag.documents import (
    DATA_DIR,
    DEFAULT_MAX_TOKENS,
    DEFAULT_OVERLAP,
    Chunk,
    batched,
    count_tokens,
    load_chunks,
)
from rag.index_schema import build_index

log = get_logger(__name__)

UPLOAD_BATCH = 100


@dataclass
class IngestResult:
    chunks: int
    uploaded: int
    deleted: int


def chunk_stats(chunks: list[Chunk]) -> dict:
    sizes = [count_tokens(c.content) for c in chunks]
    by_type: dict[str, int] = {}
    for c in chunks:
        by_type[c.doc_type] = by_type.get(c.doc_type, 0) + 1
    return {
        "chunks": len(chunks),
        "files": len({c.doc_path for c in chunks}),
        "min_tokens": min(sizes, default=0),
        "max_tokens": max(sizes, default=0),
        "avg_tokens": round(sum(sizes) / len(sizes)) if sizes else 0,
        "by_doc_type": dict(sorted(by_type.items())),
    }


def ingest(
    chunks: list[Chunk],
    *,
    index_client,
    client,
    embedder: Embedder,
    index_name: str,
    recreate: bool = False,
) -> IngestResult:
    """Create the index if needed, upload all chunks and remove stale ones."""
    if recreate:
        names = set(index_client.list_index_names())
        if index_name in names:
            index_client.delete_index(index_name)
            log.info("deleted index", extra={"index": index_name})
    index_client.create_or_update_index(build_index(index_name))

    uploaded = 0
    for batch in batched(chunks, UPLOAD_BATCH):
        vectors = embedder.embed([c.content for c in batch])
        docs = [c.to_document(v) for c, v in zip(batch, vectors, strict=True)]
        results = client.merge_or_upload_documents(documents=docs)
        failed = [r.key for r in results if not r.succeeded]
        if failed:
            raise RuntimeError(f"upload failed for {len(failed)} documents: {failed[:5]}")
        uploaded += len(docs)
        log.info("uploaded batch", extra={"count": len(docs), "total": uploaded})

    current = {c.id for c in chunks}
    existing = {doc["id"] for doc in client.search(search_text="*", select=["id"], top=1000)}
    stale = sorted(existing - current)
    for batch in batched(stale, UPLOAD_BATCH):
        client.delete_documents(documents=[{"id": key} for key in batch])
    if stale:
        log.info("deleted stale chunks", extra={"count": len(stale)})
    return IngestResult(chunks=len(chunks), uploaded=uploaded, deleted=len(stale))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", type=Path, default=DATA_DIR)
    parser.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS)
    parser.add_argument("--overlap", type=float, default=DEFAULT_OVERLAP)
    parser.add_argument("--index", default=None, help="index name (default SEARCH_INDEX)")
    parser.add_argument("--recreate", action="store_true", help="drop and recreate the index")
    parser.add_argument("--dry-run", action="store_true", help="chunk only, no Azure calls")
    args = parser.parse_args(argv)
    configure_logging()

    chunks = load_chunks(args.data, max_tokens=args.max_tokens, overlap=args.overlap)
    stats = chunk_stats(chunks)
    print(
        f"{stats['chunks']} chunks from {stats['files']} files; tokens per chunk "
        f"min {stats['min_tokens']}, avg {stats['avg_tokens']}, max {stats['max_tokens']}; "
        f"by type {stats['by_doc_type']}"
    )
    if args.dry_run:
        return 0

    settings = get_settings()
    index_name = args.index or settings.search_index
    result = ingest(
        chunks,
        index_client=search_index_client(settings),
        client=search_client(settings, index_name),
        embedder=AzureOpenAIEmbedder(),
        index_name=index_name,
        recreate=args.recreate,
    )
    print(
        f"index {index_name!r}: uploaded {result.uploaded} chunks, "
        f"removed {result.deleted} stale chunks"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
