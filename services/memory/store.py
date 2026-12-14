"""Memory stores: Cosmos DB for real runs, in-memory for tests and offline use.

Cosmos authentication prefers Entra ID (managed identity or az login with the
"Cosmos DB Built-in Data Contributor" role); COSMOS_KEY is the fallback. The database and
containers are created on first use if missing.
"""

from __future__ import annotations

from typing import Protocol

from common.config import Settings, get_settings
from services.code_validator_agent.memory import FeedbackEntry
from services.memory.models import FindingRecord, FindingStatus, RunRecord, now

CONTAINERS = ("findings", "feedback", "runs", "deliveries")
PARTITION_KEY = "/repo"


class MemoryStore(Protocol):
    def entries(self, repo: str) -> list[FeedbackEntry]: ...  # FeedbackStore interface
    def add_feedback(self, entry: FeedbackEntry) -> FeedbackEntry: ...
    def findings(self, repo: str, status: FindingStatus | None = None) -> list[FindingRecord]: ...
    def upsert_findings(self, records: list[FindingRecord]) -> None: ...
    def save_run(self, run: RunRecord) -> None: ...
    def runs(self, repo: str) -> list[RunRecord]: ...
    def seen_delivery(self, repo: str, delivery_id: str) -> bool: ...


class InMemoryMemory:
    def __init__(self):
        self._feedback: dict[str, FeedbackEntry] = {}
        self._findings: dict[tuple[str, str], FindingRecord] = {}
        self._runs: dict[tuple[str, str], RunRecord] = {}
        self._deliveries: set[tuple[str, str]] = set()

    def seen_delivery(self, repo: str, delivery_id: str) -> bool:
        """Record a webhook delivery; True if it was already recorded."""
        key = (repo, delivery_id)
        if key in self._deliveries:
            return True
        self._deliveries.add(key)
        return False

    def entries(self, repo: str) -> list[FeedbackEntry]:
        return sorted(
            (e for e in self._feedback.values() if e.repo == repo), key=lambda e: e.created_at
        )

    def add_feedback(self, entry: FeedbackEntry) -> FeedbackEntry:
        self._feedback[entry.id] = entry
        return entry

    def findings(self, repo: str, status: FindingStatus | None = None) -> list[FindingRecord]:
        return [
            r
            for (r_repo, _), r in sorted(self._findings.items())
            if r_repo == repo and (status is None or r.status is status)
        ]

    def upsert_findings(self, records: list[FindingRecord]) -> None:
        for r in records:
            self._findings[(r.repo, r.id)] = r.model_copy(deep=True)

    def save_run(self, run: RunRecord) -> None:
        self._runs[(run.repo, run.id)] = run.model_copy(deep=True)

    def runs(self, repo: str) -> list[RunRecord]:
        return sorted(
            (r for (r_repo, _), r in self._runs.items() if r_repo == repo),
            key=lambda r: r.started_at,
        )


class CosmosMemory:
    """Memory on Azure Cosmos DB (NoSQL API)."""

    def __init__(self, client=None, settings: Settings | None = None, *, create: bool = True):
        s = settings or get_settings()
        if client is None:
            from azure.cosmos import CosmosClient

            if not s.cosmos_endpoint:
                raise RuntimeError("COSMOS_ENDPOINT is not set")
            if s.cosmos_key is not None and s.cosmos_key.get_secret_value():
                credential = s.cosmos_key.get_secret_value()
            else:
                from rag.azure_clients import _credential

                credential = _credential()
            client = CosmosClient(s.cosmos_endpoint, credential=credential)
        if create:
            from azure.cosmos import PartitionKey

            db = client.create_database_if_not_exists(s.cosmos_db)
            self._c = {
                name: db.create_container_if_not_exists(
                    id=name, partition_key=PartitionKey(path=PARTITION_KEY)
                )
                for name in CONTAINERS
            }
        else:
            db = client.get_database_client(s.cosmos_db)
            self._c = {name: db.get_container_client(name) for name in CONTAINERS}

    def _query(self, container: str, repo: str, sql: str, **params) -> list[dict]:
        parameters = [{"name": "@repo", "value": repo}] + [
            {"name": f"@{k}", "value": v} for k, v in params.items()
        ]
        return list(
            self._c[container].query_items(query=sql, parameters=parameters, partition_key=repo)
        )

    def entries(self, repo: str) -> list[FeedbackEntry]:
        rows = self._query(
            "feedback", repo, "SELECT * FROM c WHERE c.repo = @repo ORDER BY c.created_at"
        )
        return [FeedbackEntry.model_validate(_strip(r)) for r in rows]

    def add_feedback(self, entry: FeedbackEntry) -> FeedbackEntry:
        self._c["feedback"].upsert_item(entry.model_dump(mode="json"))
        return entry

    def findings(self, repo: str, status: FindingStatus | None = None) -> list[FindingRecord]:
        if status is None:
            rows = self._query("findings", repo, "SELECT * FROM c WHERE c.repo = @repo")
        else:
            rows = self._query(
                "findings",
                repo,
                "SELECT * FROM c WHERE c.repo = @repo AND c.status = @status",
                status=status.value,
            )
        return sorted((FindingRecord.model_validate(_strip(r)) for r in rows), key=lambda r: r.id)

    def upsert_findings(self, records: list[FindingRecord]) -> None:
        for r in records:
            self._c["findings"].upsert_item(r.model_dump(mode="json"))

    def save_run(self, run: RunRecord) -> None:
        self._c["runs"].upsert_item(run.model_dump(mode="json"))

    def seen_delivery(self, repo: str, delivery_id: str) -> bool:
        """Record a webhook delivery atomically; True if it was already recorded."""
        from azure.cosmos.exceptions import CosmosResourceExistsError

        try:
            self._c["deliveries"].create_item({"id": delivery_id, "repo": repo, "at": now()})
        except CosmosResourceExistsError:
            return True
        return False

    def runs(self, repo: str) -> list[RunRecord]:
        rows = self._query("runs", repo, "SELECT * FROM c WHERE c.repo = @repo")
        return sorted(
            (RunRecord.model_validate(_strip(r)) for r in rows), key=lambda r: r.started_at
        )


def _strip(doc: dict) -> dict:
    """Drop Cosmos system properties (_rid, _etag, _ts, ...)."""
    return {k: v for k, v in doc.items() if not k.startswith("_")}


def memory_from_settings(settings: Settings | None = None) -> MemoryStore:
    s = settings or get_settings()
    return CosmosMemory(settings=s) if s.cosmos_endpoint else InMemoryMemory()
