"""Azure OpenAI and Azure AI Search clients for the RAG pipeline.

Authentication prefers Microsoft Entra ID (managed identity in Azure, ``az login``
locally). If an API key is set in the environment (from .env locally, from Key Vault in
Azure) it is used instead, for identities that have no data-plane role. Keys are never
logged.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from common.config import Settings, get_settings
from rag.documents import batched

# Index vector size. Requested explicitly, so text-embedding-3-large (3072 by default)
# also fits the index; for text-embedding-3-small 1536 is its native size.
EMBED_DIMENSIONS = 1536
COGNITIVE_SCOPE = "https://cognitiveservices.azure.com/.default"


class ConfigError(RuntimeError):
    """Required configuration is missing."""


class Embedder(Protocol):
    def embed(self, texts: Sequence[str]) -> list[list[float]]: ...


def _credential():
    from azure.identity import DefaultAzureCredential

    return DefaultAzureCredential(exclude_interactive_browser_credential=True)


def openai_base_url(endpoint: str) -> str:
    """Accept either the resource URL or the /openai/v1 URL and return the v1 base."""
    base = endpoint.rstrip("/")
    if not base.endswith("/openai/v1"):
        base += "/openai/v1"
    return base + "/"


def openai_client(settings: Settings | None = None):
    """An OpenAI client pointed at the Azure OpenAI v1 endpoint."""
    from openai import OpenAI

    s = settings or get_settings()
    if not s.aoai_endpoint:
        raise ConfigError("AOAI_ENDPOINT is not set")
    if s.aoai_api_key is not None and s.aoai_api_key.get_secret_value():
        api_key = s.aoai_api_key.get_secret_value()
    else:
        from azure.identity import get_bearer_token_provider

        api_key = get_bearer_token_provider(_credential(), COGNITIVE_SCOPE)
    return OpenAI(base_url=openai_base_url(s.aoai_endpoint), api_key=api_key, max_retries=3)


class AzureOpenAIEmbedder:
    """Embeds text with the embedding deployment, in batches."""

    def __init__(self, client=None, deployment: str | None = None, batch_size: int = 16):
        s = get_settings()
        self._client = client or openai_client(s)
        self._deployment = deployment or s.embed_deployment
        self._batch_size = batch_size

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for batch in batched(list(texts), self._batch_size):
            response = self._client.embeddings.create(
                model=self._deployment, input=batch, dimensions=EMBED_DIMENSIONS
            )
            vectors.extend(item.embedding for item in sorted(response.data, key=lambda d: d.index))
        return vectors


def search_credential(settings: Settings | None = None):
    s = settings or get_settings()
    if s.search_api_key is not None and s.search_api_key.get_secret_value():
        from azure.core.credentials import AzureKeyCredential

        return AzureKeyCredential(s.search_api_key.get_secret_value())
    return _credential()


def _search_endpoint(s: Settings) -> str:
    if not s.search_endpoint:
        raise ConfigError("SEARCH_ENDPOINT is not set")
    return s.search_endpoint


def search_index_client(settings: Settings | None = None):
    from azure.search.documents.indexes import SearchIndexClient

    s = settings or get_settings()
    return SearchIndexClient(_search_endpoint(s), search_credential(s))


def search_client(settings: Settings | None = None, index_name: str | None = None):
    from azure.search.documents import SearchClient

    s = settings or get_settings()
    return SearchClient(_search_endpoint(s), index_name or s.search_index, search_credential(s))
