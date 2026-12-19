"""Sink в JSONL: одна строка на исходный URL. Затем грузится в Postgres копией (Фаза 2)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Sequence

if TYPE_CHECKING:
    from ..core.models import Record


class JsonlSink:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._file = None

    async def write(self, records: Sequence[Record]) -> int:
        if self._file is None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._file = self._path.open("a", encoding="utf-8")
        self._file.write("".join(json.dumps(record.to_dict(), ensure_ascii=False) + "\n" for record in records))
        self._file.flush()
        return len(records)

    async def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None
