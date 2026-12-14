"""Where published reports go. Local folder now; Azure Blob Storage in Phase 12."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Protocol

_SCAN_ID = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


class ReportStore(Protocol):
    def save(self, scan_id: str, report: dict) -> str: ...
    def load(self, scan_id: str) -> dict | None: ...


class LocalReportStore:
    def __init__(self, base: Path | str):
        self._base = Path(base)

    def _path(self, scan_id: str) -> Path:
        if not _SCAN_ID.match(scan_id):
            raise ValueError("invalid scan id")
        return self._base / f"{scan_id}.json"

    def save(self, scan_id: str, report: dict) -> str:
        path = self._path(scan_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=1), encoding="utf-8")
        return path.resolve().as_uri()

    def load(self, scan_id: str) -> dict | None:
        path = self._path(scan_id)
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
