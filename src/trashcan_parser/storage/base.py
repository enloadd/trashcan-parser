"""Контракт sink: конвейер отдаёт записи пачками."""
from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, Sequence

if TYPE_CHECKING:
    from ..core.models import Record


class Sink(Protocol):
    async def write(self, records: Sequence[Record]) -> int: ...

    async def close(self) -> None: ...
