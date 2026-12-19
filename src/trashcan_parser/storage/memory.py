"""Sink в память: тесты и dry-run."""
from __future__ import annotations

from typing import TYPE_CHECKING, Sequence

if TYPE_CHECKING:
    from ..core.models import Record


class MemorySink:
    def __init__(self) -> None:
        self.records: list[Record] = []
        self.batches = 0

    async def write(self, records: Sequence[Record]) -> int:
        self.records.extend(records)
        self.batches += 1
        return len(records)

    async def close(self) -> None:
        return None
