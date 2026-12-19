"""Движок резолва: прокси → адаптер хоста → вердикт → отчёт пулу. Здесь же общий проход по редирект-цепочке.

Сбой по вине прокси или бан — не приговор URL: движок повторяет через другой прокси
(до resolve.max_attempts). Итог по URL и лог всех попыток возвращаются вместе.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Awaitable

from yarl import URL

from ..proxy.base import NoProxyAvailable, Outcome
from .models import (
    EMPTY_PAGE,
    KIND_ERROR,
    KIND_LOCAL,
    KIND_SERVER,
    KIND_TLS,
    PROXY_FAULT_KINDS,
    Attempt,
    Hop,
    ResolveResult,
    Response,
    Status,
)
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
MAX_HANDOFFS = 5  # шортнер → шортнер → ... : передач цели другому хосту не бесконечно много


@dataclass(slots=True)
class ResolveContext:
    """Инструменты адаптера: транспорт через выданный прокси, лог хопов попытки, передача цели другому адаптеру."""

    transport: Transport
    proxy: Proxy | None
    max_hops: int
    max_bytes: int
    registry: Registry
    hops: list[Hop] = field(default_factory=list)  # каждый запрос попытки; Resolver отдаёт этот список в результат
    depth: int = 0  # сколько раз цель уже передавалась другому хосту

    def fetch(
        self, url: str, *, method: str = "GET", data=None, headers: dict[str, str] | None = None, max_bytes: int | None = None
    ) -> Awaitable[Response]:
        return self.transport.fetch(
            self.proxy, url, max_bytes=self.max_bytes if max_bytes is None else max_bytes, method=method, data=data, headers=headers
        )

    async def step(
        self, url: str, *, method: str = "GET", data=None, headers: dict[str, str] | None = None, max_bytes: int | None = None
    ) -> Response:
        """Один запрос попытки: выполняется и попадает в лог хопов. max_bytes — лимит тела этого запроса."""
        resp = await self.fetch(url, method=method, data=data, headers=headers, max_bytes=max_bytes)
        self.hops.append(Hop(resp.url, resp.status, resp.mime, resp.total_ms, method))
        logger.debug("hop %02d %s %s -> %d %s %.0fms", len(self.hops), method, resp.url, resp.status, resp.mime or "-", resp.total_ms)
        return resp

    async def walk(self, url: str, *, method: str = "GET", max_bytes: int | None = None) -> Response:
        """Цепочка редиректов. method="HEAD" — узнать тип и имя файла по заголовкам, не качая тело."""
        return await walk_chain(self, url, method, max_bytes)

    async def follow(self, url: str, *, source: str) -> ResolveResult:
        """Цель шортнера или редиректа — самостоятельная ссылка: её разбирает адаптер её хоста.

        Возвращается вердикт по исходной ссылке source (media и final_url — от цели).
        """
        if self.depth >= MAX_HANDOFFS:
            return ResolveResult(source, Status.ERROR, final_url=url, error=f"handoff limit {MAX_HANDOFFS}", error_kind=KIND_LOCAL)
        inner = ResolveContext(
            self.transport, self.proxy, self.max_hops, self.max_bytes, self.registry, hops=self.hops, depth=self.depth + 1
        )
        result = await self.registry.for_url(url).resolve(inner, url)
        result.url = source
        result.final_url = result.final_url or url
        return result


async def walk_chain(ctx: ResolveContext, url: str, method: str = "GET", max_bytes: int | None = None) -> Response:
    """Идёт по 3xx не дольше max_hops переходов. Стоп раньше, если ответ — уже медиа, сбой или цель
    лежит на хосте со своим адаптером (её разбирает он, страницу цели не качаем). Каждый хоп логируется."""
    current = url
    resp: Response | None = None
    for _ in range(ctx.max_hops + 1):  # max_hops переходов = max_hops + 1 запросов
        resp = await ctx.step(current, method=method, max_bytes=max_bytes)
        if not resp.ok or resp.is_media or resp.status not in REDIRECT_STATUSES or not resp.location:
            return resp
        try:
            current = str(URL(current).join(URL(resp.location, encoded=True)))
        except ValueError as exc:
            resp.error = f"bad redirect target: {exc}"[:300]
            resp.error_kind = KIND_LOCAL
            return resp
        if ctx.registry.knows(current):
            return resp  # отдаём сам 302: адрес цели — в resp.location
    resp.error = f"redirect chain exceeded {ctx.max_hops} hops"
    resp.error_kind = KIND_ERROR
    return resp


def should_retry(result: ResolveResult, index: int, max_attempts: int) -> bool:
    """Повторять только там, где другой прокси может изменить итог."""
    if index + 1 >= max_attempts:
        return False
    if result.status is Status.BANNED:
        return True
    if result.status is Status.ERROR:
        # tls — как правило прокси подсовывает свой сертификат (вживую поймано на pixeldrain): другому прокси
        # повторить дёшево, а штрафовать за это пул нельзя — бывает и правда плохой сертификат у хоста
        return result.error_kind in PROXY_FAULT_KINDS or result.error_kind in (KIND_SERVER, KIND_TLS)
    if result.status is Status.DEAD and result.error == EMPTY_PAGE:
        return index == 0  # пустую страницу подтверждаем вторым прокси — один раз
    return False


class Resolver:
    def __init__(
        self,
        transport: Transport,
        registry: Registry,
        pool: ProxyProvider,
        *,
        max_hops: int = 10,
        max_bytes: int = 2_000_000,
        max_attempts: int = 3,
    ) -> None:
        self._transport = transport
        self._registry = registry
        self._pool = pool
        self._max_hops = max_hops
        self._max_bytes = max_bytes
        self._max_attempts = max_attempts

    async def resolve(self, url: str) -> ResolveResult:
        started = time.perf_counter()
        scheme = url.partition(":")[0]
        tried: set[str] = set()
        attempts: list[Attempt] = []
        result: ResolveResult | None = None
        for index in range(self._max_attempts):
            try:
                proxy = await self._pool.acquire(exclude=frozenset(tried), scheme=scheme)
            except NoProxyAvailable:
                if result is None:
                    raise  # пула нет — воркер запишет ERROR
                break  # повторить нечем: возвращаем последний вердикт
            if proxy is not None:
                tried.add(proxy.fp)
            result = await self._attempt(url, scheme, proxy)
            attempts.append(Attempt(result.proxy, result.status.value, result.error_kind, result.error, len(result.hops)))
            if not should_retry(result, index, self._max_attempts):
                break
        result.attempts = attempts
        result.elapsed_ms = (time.perf_counter() - started) * 1000
        return result

    async def _attempt(self, url: str, scheme: str, proxy: Proxy | None) -> ResolveResult:
        adapter = self._registry.for_url(url)
        ctx = ResolveContext(self._transport, proxy, self._max_hops, self._max_bytes, self._registry)
        started = time.perf_counter()
        try:
            result = await adapter.resolve(ctx, url)
        except Exception as exc:  # баг адаптера не должен валить миллионный прогон
            logger.warning("адаптер упал на %s: %r", url, exc)
            result = ResolveResult(url, Status.ERROR, error=f"{type(exc).__name__}: {exc}"[:300], error_kind=KIND_LOCAL)
        result.hops = ctx.hops  # лог попытки ведёт контекст: адаптеру достаточно звать ctx.step / ctx.walk / ctx.follow
        result.url = url
        result.proxy = proxy.endpoint if proxy is not None else None
        result.elapsed_ms = (time.perf_counter() - started) * 1000

        outcome = OUTCOME_BY_STATUS[result.status]
        if outcome is Outcome.FAIL and result.error_kind not in PROXY_FAULT_KINDS:
            outcome = Outcome.NEUTRAL
        await self._pool.report(
            proxy,
            outcome,
            error_kind=result.error_kind,
            latency_ms=result.elapsed_ms,
            http_status=result.hops[-1].status if result.hops else 0,
            scheme=scheme,
        )
        if outcome is Outcome.BAN and proxy is not None:
            await self._transport.drop(proxy)  # соединения и cookie забаненного прокси больше не нужны
        return result
