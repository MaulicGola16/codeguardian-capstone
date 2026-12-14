"""Azure AI Search index definition for the security knowledge base.

Fields follow the project guide (section 4.6): id, content, content_vector, source, topic,
language, cwe_id, owasp_id and mandatory, plus title, heading, url, doc_path, doc_type,
rule_id and severity_hint so answers can cite exactly where a passage came from.
"""

from __future__ import annotations

from rag.azure_clients import EMBED_DIMENSIONS

VECTOR_PROFILE = "cg-hnsw-profile"
VECTOR_ALGORITHM = "cg-hnsw"


def build_index(name: str, dimensions: int = EMBED_DIMENSIONS):
    from azure.search.documents.indexes.models import (
        HnswAlgorithmConfiguration,
        HnswParameters,
        SearchableField,
        SearchField,
        SearchFieldDataType,
        SearchIndex,
        SimpleField,
        VectorSearch,
        VectorSearchAlgorithmMetric,
        VectorSearchProfile,
    )

    string = SearchFieldDataType.String
    fields = [
        SimpleField(name="id", type=string, key=True, filterable=True),
        SearchableField(name="content", type=string, analyzer_name="en.microsoft"),
        SearchField(
            name="content_vector",
            type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
            searchable=True,
            vector_search_dimensions=dimensions,
            vector_search_profile_name=VECTOR_PROFILE,
        ),
        SearchableField(name="title", type=string),
        SearchableField(name="heading", type=string),
        SimpleField(name="source", type=string, filterable=True, facetable=True),
        SimpleField(name="url", type=string),
        SimpleField(name="doc_path", type=string, filterable=True, facetable=True),
        SimpleField(name="doc_type", type=string, filterable=True, facetable=True),
        SimpleField(name="topic", type=string, filterable=True, facetable=True),
        SimpleField(name="language", type=string, filterable=True, facetable=True),
        SearchableField(name="cwe_id", collection=True, filterable=True, facetable=True),
        SearchableField(name="owasp_id", collection=True, filterable=True, facetable=True),
        SimpleField(
            name="mandatory", type=SearchFieldDataType.Boolean, filterable=True, facetable=True
        ),
        SearchableField(name="rule_id", type=string, filterable=True),
        SimpleField(name="severity_hint", type=string, filterable=True, facetable=True),
    ]
    vector_search = VectorSearch(
        algorithms=[
            HnswAlgorithmConfiguration(
                name=VECTOR_ALGORITHM,
                parameters=HnswParameters(metric=VectorSearchAlgorithmMetric.COSINE),
            )
        ],
        profiles=[
            VectorSearchProfile(name=VECTOR_PROFILE, algorithm_configuration_name=VECTOR_ALGORITHM)
        ],
    )
    return SearchIndex(name=name, fields=fields, vector_search=vector_search)
