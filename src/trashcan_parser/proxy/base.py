"""Контракт пула прокси: acquire → запрос → report."""
from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING, Protocol

from ..core.models import KIND_OK

if TYPE_CHECKING:
    from .models import Proxy


class Outcome(StrEnum):
    OK = "ok"  # прокси отработал (страница получена; её DEAD — не его вина)
    FAIL = "fail"
    BAN = "ban"  # хост ответил 403/429
    NEUTRAL = "neutral"  # сбой не по вине прокси: наши локальные ресурсы, 5xx хоста


class NoProxyAvailable(Exception):
    """Свободного живого прокси нет: все в cooldown или заняты."""


class ProxyProvider(Protocol):
    def __len__(self) -> int: ...  # сколько прокси в пуле (Фаза 1: размер горячего слайса)

    async def acquire(self) -> Proxy | None: ...

    async def report(
        self, proxy: Proxy | None, outcome: Outcome, *, error_kind: str = KIND_OK, latency_ms: float = 0.0
    ) -> None: ...
