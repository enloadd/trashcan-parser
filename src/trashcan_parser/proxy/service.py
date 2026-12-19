"""Пул + health-checker + сверка с БД harvester + (если задан) зеркало в Redis. Один start/stop для CLI."""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING

from ..core.config import Settings
from .health import HealthChecker
from .models import Proxy
from .pool import Pool
from .redis_mirror import RedisMirror
from .sqlite_source import load_working

if TYPE_CHECKING:
    from ..core.transport import Transport

logger = logging.getLogger("trashcan.proxy")


class ProxyService:
    def __init__(
        self,
        settings: Settings,
        transport: Transport,
        *,
        source: Callable[[], Sequence[Proxy]] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        cfg = settings.proxy
        self._cfg = cfg
        self._source = source or (lambda: load_working(cfg.db_path, cfg.statuses, cfg.types))
        self.pool = Pool(
            max_in_flight=cfg.max_in_flight,
            acquire_timeout_s=cfg.acquire_timeout_s,
            ban_cooldown_s=cfg.ban_cooldown_s,
            fault_reprobe_s=cfg.fault_reprobe_s,
            fault_pause_s=cfg.fault_pause_s,
            max_fail_streak=cfg.max_fail_streak,
            window_size=cfg.window_size,
            min_window=cfg.min_window,
            max_error_rate=cfg.max_error_rate,
            hot_ttl_s=cfg.hot_ttl_s,
            probe_interval_s=cfg.health_interval_s,
            probe_max_backoff_s=cfg.probe_max_backoff_s,
            clock=clock,
        )
        self.health = HealthChecker(
            self.pool,
            transport,
            probe_urls=cfg.probe_urls,
            interval_s=cfg.health_interval_s,
            timeout_s=cfg.probe_timeout_s,
            concurrency=cfg.probe_concurrency,
            reload_interval_s=cfg.reload_interval_s,
            source=self._source,
            clock=clock,
        )
        self.mirror = RedisMirror.connect(cfg.redis_url, sync_interval_s=cfg.redis_sync_interval_s) if cfg.redis_url else None
        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()

    async def start(self) -> int:
        """Загрузить «рабочих» из БД, прогреть пул пробами, запустить фон. Возвращает число горячих."""
        added, _ = self.pool.load(await asyncio.to_thread(self._source))
        hot = await self.health.warm_up(self._cfg.warmup_timeout_s)
        logger.info("прогрев пула: из %d прокси горячих %d", added, hot)
        self._tasks = [asyncio.create_task(self.health.run(self._stop))]
        if self.mirror is not None:
            if await self.mirror.ping():
                self._tasks.append(asyncio.create_task(self.mirror.run(self.pool, self._stop)))
            else:
                logger.warning("Redis по адресу из proxy.redis_url не отвечает — работаем без зеркала")
                await self.mirror.close()
                self.mirror = None
        return hot

    async def stop(self) -> None:
        # Отменяем, а не ждём: круг проб по мёртвым прокси может идти десятки секунд, и ждать его при остановке незачем.
        self._stop.set()
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        if self.mirror is not None:
            await self.mirror.close()

    def describe(self) -> str:
        stats = self.health.stats
        return (
            self.pool.describe()
            + f"; проб: {stats['probed']} (успешно {stats['ok']}, подозрений на эндпоинт {stats['endpoint_suspect']})"
        )
