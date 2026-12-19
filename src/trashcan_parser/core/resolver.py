"""Движок резолва: прокси → адаптер хоста → вердикт → отчёт пулу. Здесь же общий проход по редирект-цепочке."""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Awaitable

from yarl import URL

from ..proxy.base import Outcome
from .models import KIND_ERROR, KIND_LOCAL, PROXY_FAULT_KINDS, Hop, Page, ResolveResult, Response, Status
from .transport import Transport

if TYPE_CHECKING:
    from ..adapters.registry import Registry
    from ..proxy.base import ProxyProvider
    from ..proxy.models import Proxy

logger = logging.getLogger("trashcan.resolver")

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
OUTCOME_BY_STATUS = {
    Status.OK: Outcome.OK,
    Status.NO_MEDIA: Outcome.OK,
    Status.DEAD: Outcome.OK,  # страница мертва, но прокси довёл до неё ответ
    Status.BANNED: Outcome.BAN,
    Status.ERROR: Outcome.FAIL,
}


@dataclass(slots=True)
class ResolveContext:
    """Инструменты адаптера: транспорт через выданный прокси и общий проход по цепочке."""

    transport: Transport
    proxy: Proxy | None
    max_hops: int
    max_bytes: int

    def fetch(self, url: str) -> Awaitable[Response]:
        return self.transport.fetch(self.proxy, url, max_bytes=self.max_bytes)

    async def walk(self, url: str) -> Page:
        return await walk_chain(self, url)


async def walk_chain(ctx: ResolveContext, url: str) -> Page:
    """Идёт по 3xx не дольше max_hops переходов. Стоп раньше, если ответ — уже медиа или сбой. Каждый хоп логируется."""
    hops: list[Hop] = []
    current = url
    resp: Response | None = None
    for _ in range(ctx.max_hops + 1):  # max_hops переходов = max_hops + 1 запросов
        resp = await ctx.fetch(current)
        hops.append(Hop(resp.url, resp.status, resp.mime, resp.total_ms))
        logger.debug("hop %02d %s -> %d %s %.0fms", len(hops), resp.url, resp.status, resp.mime or "-", resp.total_ms)
        if not resp.ok or resp.is_media or resp.status not in REDIRECT_STATUSES or not resp.location:
            return Page(resp, hops)
        try:
            current = str(URL(current).join(URL(resp.location, encoded=True)))
        except ValueError as exc:
            resp.error = f"bad redirect target: {exc}"[:300]
            resp.error_kind = KIND_LOCAL
            return Page(resp, hops)
    resp.error = f"redirect chain exceeded {ctx.max_hops} hops"
    resp.error_kind = KIND_ERROR
    return Page(resp, hops)


class Resolver:
    def __init__(self, transport: Transport, registry: Registry, pool: ProxyProvider, *, max_hops: int = 10, max_bytes: int = 2_000_000) -> None:
        self._transport = transport
        self._registry = registry
        self._pool = pool
        self._max_hops = max_hops
        self._max_bytes = max_bytes

    async def resolve(self, url: str) -> ResolveResult:
        started = time.perf_counter()
        proxy = await self._pool.acquire()  # NoProxyAvailable всплывает: воркер запишет ERROR
        adapter = self._registry.for_url(url)
        ctx = ResolveContext(self._transport, proxy, self._max_hops, self._max_bytes)
        try:
            result = await adapter.resolve(ctx, url)
        except Exception as exc:  # баг адаптера не должен валить миллионный прогон
            logger.warning("адаптер упал на %s: %r", url, exc)
            result = ResolveResult(url, Status.ERROR, error=f"{type(exc).__name__}: {exc}"[:300], error_kind=KIND_LOCAL)
        result.proxy = proxy.endpoint if proxy is not None else None
        result.elapsed_ms = (time.perf_counter() - started) * 1000

        outcome = OUTCOME_BY_STATUS[result.status]
        if outcome is Outcome.FAIL and result.error_kind not in PROXY_FAULT_KINDS:
            outcome = Outcome.NEUTRAL
        await self._pool.report(proxy, outcome, error_kind=result.error_kind, latency_ms=result.elapsed_ms)
        if outcome is Outcome.BAN and proxy is not None:
            await self._transport.drop(proxy)
        return result
