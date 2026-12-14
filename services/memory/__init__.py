"""Long-term memory (Phase 7): findings history, developer feedback and scan runs.

Cosmos DB holds three containers, all partitioned by repository: ``findings`` (one
document per finding fingerprint, with first/last seen and fixed status), ``feedback``
(developer decisions) and ``runs`` (one document per scan). ``InMemoryMemory`` has the
same interface for tests and offline runs.
"""

from services.memory.store import CosmosMemory, InMemoryMemory, MemoryStore

__all__ = ["CosmosMemory", "InMemoryMemory", "MemoryStore"]
