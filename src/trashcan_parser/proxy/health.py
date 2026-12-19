"""Health-checker: прогрев пула пробами, фоновые перепроверки, выбивание деградов, резерв с backoff.

Проба — тот же транспорт, что и боевые запросы: GET к echo-эндпоинту через прокси, ответ должен
содержать IP. Непроверенный прокси не уходит в работу, поэтому старт начинается с прогрева (warm_up).
"""
from __future__ import annotations

import asyncio
import logging
import math
import re
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ..core.config import DEFAULT_PROBE_URLS
from ..core.models import PROXY_FAULT_KINDS
from .models import Proxy, ProxyState

if TYPE_CHECKING:
    from ..core.transport import Transport
    from .pool import Pool

logger = logging.getLogger("trashcan.health")

#: Ответ пробы должен содержать IP: отсекает веб-серверы, случайно слушающие на порту «прокси», и чёрные заглушки.
IP_RE = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b|(?<![\w:])(?:[0-9a-f]{0,4}:){3,7}[0-9a-f]{0,4}(?![\w:])", re.IGNORECASE
)
MIN_WAKE_S = 0.2  # потолок частоты кругов: упавший круг не должен молотить вхолостую


@dataclass(frozen=True, slots=True)
class ProbeResult:
    alive: bool
    latency_ms: float = 0.0
    https_ok: bool | None = None  # None — способность к HTTPS не выяснена


class HealthChecker:
    def __init__(
        self,
        pool: Pool,
        transport: Transport,
        *,
        probe_urls: Sequence[str] = DEFAULT_PROBE_URLS,
        interval_s: float = 30.0,
        timeout_s: float = 8.0,
        concurrency: int = 32,
        reload_interval_s: float = 60.0,
        source: Callable[[], Sequence[Proxy]] | None = None,
        mass_failure_ratio: float = 0.8,
        mass_min_hot: int = 3,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._pool = pool
        self._transport = transport
        self._probe_urls = tuple(probe_urls)
        self._interval_s = interval_s
        self._timeout_s = timeout_s
        self._concurrency = concurrency
        self._reload_interval_s = reload_interval_s
        self._source = source
        self._mass_failure_ratio = mass_failure_ratio
        self._mass_min_hot = mass_min_hot
        self._clock = clock
        self.stats: Counter[str] = Counter()
        self._pending: asyncio.Task | None = None  # круг прогрева, не уложившийся в отведённое время

    # ---- прогрев и фоновый цикл ---------------------------------------------------------------------------

    async def warm_up(self, timeout_s: float) -> int:
        """Первый круг проб с дедлайном. Успехи применяются на лету, так что горячие появляются через секунды.
        Не уложились — возвращаем то, что успело, круг доедет в фоне."""
        task = asyncio.create_task(self.probe_round())
        done, _ = await asyncio.wait({task}, timeout=timeout_s)
        if not done:
            self._pending = task
        return self._pool.hot_count()

    async def run(self, stop: asyncio.Event) -> None:
        """Фоновый цикл до stop. Любой сбой круга логируется, цикл не умирает: без проб пул останется без резерва."""
        if self._pending is not None:
            await asyncio.gather(self._pending, return_exceptions=True)
            self._pending = None
        next_reload = self._clock() + self._reload_interval_s
        while not stop.is_set():
            try:
                await self.probe_round()
                if self._source is not None and self._clock() >= next_reload:
                    await self.reload()
                    next_reload = self._clock() + self._reload_interval_s
            except Exception:
                logger.exception("health: круг проб упал, продолжаем")
            try:
                await asyncio.wait_for(stop.wait(), self._wake_delay())
            except TimeoutError:
                pass

    def _wake_delay(self) -> float:
        """До следующего круга — не дольше interval_s, но если выбитый назначен на пробу раньше — до него."""
        waiting = [state.next_probe_at for state in self._pool.snapshot() if not state.hot and not state.removed]
        if not waiting:
            return self._interval_s
        # Пол — от раскрутки впустую (упавший круг оставляет пробу «назначенной»), но не выше самого интервала.
        floor = min(MIN_WAKE_S, self._interval_s)
        return max(floor, min(self._interval_s, min(waiting) - self._clock()))

    async def reload(self) -> tuple[int, int]:
        """Сверить пул с БД harvester: прокси, переставшие быть «рабочими», из работы убираются."""
        added, removed = self._pool.load(await asyncio.to_thread(self._source))
        self.stats["reloads"] += 1
        if added or removed:
            logger.info("health: сверка с БД — добавлено %d, убрано %d", added, removed)
        return added, removed

    # ---- круг проб -----------------------------------------------------------------------------------------

    async def probe_round(self) -> None:
        """Пробует всё назначенное к пробе. Успех применяется сразу же — не после всего круга:
        из 200 прокси половина мертва, и ждать их таймаутов, чтобы начать работать, нельзя."""
        due = self._pool.due_for_probe()
        if not due:
            return
        self.stats["rounds"] += 1
        probed_hot = sum(1 for state in due if state.hot)
        failed_hot: list[ProxyState] = []
        semaphore = asyncio.Semaphore(self._concurrency)

        async def one(state: ProxyState) -> None:
            async with semaphore:
                probe = await self._probe(state)
            self.stats["probed"] += 1
            if probe.alive:
                self._pool.probe_ok(state, probe.latency_ms, probe.https_ok)
                self.stats["ok"] += 1
            elif state.hot:  # выбивание горячих — после контроля эндпоинта, в конце круга
                failed_hot.append(state)
            else:
                self._pool.probe_failed(state, demote=True)  # резерв: только backoff
                self.stats["failed"] += 1

        await asyncio.gather(*(one(state) for state in due))
        demote = await self._check_endpoint(failed_hot, probed_hot)
        for state in failed_hot:
            self._pool.probe_failed(state, demote=demote)
            self.stats["failed"] += 1

    async def _probe(self, state: ProxyState) -> ProbeResult:
        https_failed = False
        for url in self._probe_urls:
            resp = await self._transport.fetch(state.proxy, url, max_bytes=8192, timeout_s=self._timeout_s)
            if resp.ok and resp.status == 200 and IP_RE.search(resp.text):
                if url.startswith("https:"):
                    return ProbeResult(True, resp.total_ms, True)
                return ProbeResult(True, resp.total_ms, False if https_failed else None)
            if not resp.ok and resp.error_kind in PROXY_FAULT_KINDS:
                return ProbeResult(False)  # сам прокси не отвечает: другие эндпоинты не помогут, таймауты на него не жжём
            https_failed = https_failed or url.startswith("https:")
        return ProbeResult(False)

    async def _check_endpoint(self, failed_hot: Sequence[ProxyState], probed_hot: int) -> bool:
        """True — провалам проб можно верить и горячих выбивать.

        Когда падают почти все горячие, похоже на отказ самого эндпоинта проб (или его блокировку
        наших выходных IP), а не на одновременную смерть прокси. Контроль — горячие, которые в этом
        круге не проваливались: падают и они — считаем, что эндпоинт, и горячих не трогаем.
        Прямых запросов без прокси не делаем.
        """
        mass = probed_hot >= self._mass_min_hot and len(failed_hot) >= math.ceil(probed_hot * self._mass_failure_ratio)
        if not mass:
            return True
        failed = set(map(id, failed_hot))
        control = [s for s in sorted(self._pool.snapshot(), key=lambda s: s.last_check, reverse=True) if s.hot and id(s) not in failed]
        for state in control[:3]:
            if (await self._probe(state)).alive:
                logger.warning(
                    "health: пробы упали у %d из %d горячих, но контрольный %s прошёл — выбиваем",
                    len(failed_hot), probed_hot, state.proxy.endpoint,
                )
                return True
        self.stats["endpoint_suspect"] += 1
        logger.warning(
            "health: пробы падают (%d из %d горячих), контроль не прошёл — похоже, эндпоинт проб недоступен; горячие не выбиваем",
            len(failed_hot), probed_hot,
        )
        return False
