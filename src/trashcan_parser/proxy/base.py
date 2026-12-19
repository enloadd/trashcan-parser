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
    BAN = "ban"  # хост ответил 403/429 или закрыл страницу щитом/CAPTCHA
    NEUTRAL = "neutral"  # сбой не по вине прокси: наши локальные ресурсы, 5xx хоста


class NoProxyAvailable(Exception):
    """Свободного горячего прокси нет: все в cooldown, заняты или пула ещё не прогрели."""


class ProxyProvider(Protocol):
    def __len__(self) -> int: ...  # всего прокси в пуле

    def hot_count(self) -> int: ...  # горячих: проверены и допущены к работе

    async def acquire(self, *, exclude: frozenset[str] = frozenset(), scheme: str = "") -> Proxy | None:
        """exclude — fp прокси, которые уже пробовали этот URL; scheme — «https» отсеивает неспособные к CONNECT."""
        ...

    async def report(
        self,
        proxy: Proxy | None,
        outcome: Outcome,
        *,
        error_kind: str = KIND_OK,
        latency_ms: float = 0.0,
        http_status: int = 0,
        scheme: str = "",
    ) -> None: ...
