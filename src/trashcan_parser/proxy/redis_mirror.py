"""Зеркало пула в Redis для нескольких нод.

Не на горячем пути: acquire/report в Redis не ходят. Фоновый sync (а) выгружает наши выбивания
в общий ZSET cooldown'ов, (б) забирает чужие, (в) пишет снапшот метрик ноды.
Redis недоступен — пул продолжает работать на своём состоянии; зеркало только помощник.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from redis.asyncio import Redis

    from .pool import Pool

logger = logging.getLogger("trashcan.redis")


class RedisMirror:
    def __init__(
        self,
        client: Redis,
        *,
        prefix: str = "trashcan:proxy",
        sync_interval_s: float = 5.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._client = client
        self._cooldowns = f"{prefix}:cooldowns"  # ZSET: fp → cooldown_until (epoch), общий для всех нод
        self._metrics = f"{prefix}:metrics:{socket.gethostname()}:{os.getpid()}"  # HASH: fp → json; своя на ноду
        self._sync_interval_s = sync_interval_s
        self._clock = clock
        self._warned = False

    @classmethod
    def connect(cls, url: str, **kwargs: Any) -> RedisMirror:
        from redis.asyncio import Redis  # импорт по требованию: без Redis модуль не нужен

        client = Redis.from_url(url, decode_responses=True, socket_connect_timeout=2, socket_timeout=2)
        return cls(client, **kwargs)

    async def ping(self) -> bool:
        try:
            return bool(await self._client.ping())
        except Exception:
            return False

    async def sync(self, pool: Pool) -> bool:
        """False — Redis недоступен; это не ошибка пула, он работает дальше на своём состоянии."""
        now = self._clock()
        try:
            pipe = self._client.pipeline(transaction=True)
            evictions = {fp: until for fp, until in pool.take_evictions() if until > now}
            if evictions:
                pipe.zadd(self._cooldowns, evictions)
            pipe.zremrangebyscore(self._cooldowns, "-inf", now)
            metrics = {fp: json.dumps(snapshot) for fp, snapshot in pool.metrics().items()}
            if metrics:
                pipe.delete(self._metrics)
                pipe.hset(self._metrics, mapping=metrics)
                pipe.expire(self._metrics, max(30, int(self._sync_interval_s * 6)))  # нода умерла — снапшот протухнет
            await pipe.execute()
            # Чтение отдельным запросом: не зависит от того, какие команды попали в конвейер выше.
            shared = await self._client.zrangebyscore(self._cooldowns, now, "+inf", withscores=True)
            active = {str(fp): float(until) for fp, until in shared or []}
            if active:
                pool.apply_shared_cooldowns(active)
            self._warned = False
            return True
        except Exception as exc:
            if not self._warned:  # не заливаем лог: Redis может лежать часами
                logger.warning("Redis недоступен (%s: %s) — пул работает без зеркала", type(exc).__name__, exc)
                self._warned = True
            return False

    async def run(self, pool: Pool, stop: asyncio.Event) -> None:
        while not stop.is_set():
            await self.sync(pool)
            try:
                await asyncio.wait_for(stop.wait(), self._sync_interval_s)
            except TimeoutError:
                pass

    async def close(self) -> None:
        try:
            await self._client.aclose()
        except Exception:
            pass
