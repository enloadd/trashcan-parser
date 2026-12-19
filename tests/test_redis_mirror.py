"""Зеркало пула в Redis — на fakeredis (эмулятор redis-py с тем же API).

На живом Redis эта часть не проверялась: его нет на машине разработки.
"""
from __future__ import annotations

import json

from fakeredis import FakeAsyncRedis
from fakes import Clock, hot_pool, state_of

from trashcan_parser.proxy.base import Outcome
from trashcan_parser.proxy.redis_mirror import RedisMirror

COOLDOWNS = "trashcan:proxy:cooldowns"


async def ban_first_proxy(pool) -> float:
    """Бан через отчёт о запросе, как в бою. Возвращает конец cooldown."""
    await pool.report(await pool.acquire(), Outcome.BAN, http_status=403)
    return state_of(pool, 1).cooldown_until


async def test_ban_is_published_and_metrics_snapshot_written():
    clock = Clock()
    pool = hot_pool(1, 2, clock=clock)
    client = FakeAsyncRedis(decode_responses=True)
    mirror = RedisMirror(client, clock=clock)

    assert await mirror.ping() is True
    until = await ban_first_proxy(pool)
    assert await mirror.sync(pool) is True

    assert float(await client.zscore(COOLDOWNS, "p1")) == until
    assert await client.zscore(COOLDOWNS, "p2") is None  # не выбитых не трогаем
    (metrics_key,) = await client.keys("trashcan:proxy:metrics:*")
    snapshot = json.loads(await client.hget(metrics_key, "p1"))
    assert {"ip", "latency_p50", "error_rate", "fail_streak", "last_check", "cooldown_until"} <= snapshot.keys()
    assert (snapshot["ban"], snapshot["hot"], snapshot["cooldown_until"]) == (1, False, until)
    assert 0 < await client.ttl(metrics_key) <= 30  # нода замолчала — снапшот протухнет
    assert pool.take_evictions() == []  # выгрузка забрала выбивание


async def test_other_node_honors_shared_cooldown_without_republishing():
    clock = Clock()
    client = FakeAsyncRedis(decode_responses=True)
    node_a = hot_pool(1, 2, clock=clock)
    node_b = hot_pool(1, 2, clock=clock)  # другая нода: тот же p1 у неё пока горячий
    mirror_a = RedisMirror(client, clock=clock)
    mirror_b = RedisMirror(client, clock=clock)
    await ban_first_proxy(node_a)
    await mirror_a.sync(node_a)

    await mirror_b.sync(node_b)

    assert (state_of(node_b, 1).hot, node_b.evictions["shared"]) == (False, 1)
    assert node_b.take_evictions() == []  # чужой бан не переиздаём — нет цикла эха
    await mirror_a.sync(node_a)
    assert node_a.evictions["shared"] == 0  # свой бан, вернувшийся из Redis, чужим не считается


async def test_expired_cooldown_is_dropped_and_not_applied():
    clock = Clock()
    client = FakeAsyncRedis(decode_responses=True)
    node_a = hot_pool(1, clock=clock)
    until = await ban_first_proxy(node_a)
    await RedisMirror(client, clock=clock).sync(node_a)

    clock.advance(until - clock.now + 1.0)  # бан истёк
    node_b = hot_pool(1, clock=clock)
    await RedisMirror(client, clock=clock).sync(node_b)

    assert state_of(node_b, 1).hot is True
    assert await client.zcard(COOLDOWNS) == 0  # протухшие записи вычищены


async def test_dead_redis_is_reported_and_pool_keeps_working():
    class DeadRedis:
        def pipeline(self, transaction=True):
            return self

        async def execute(self):
            raise ConnectionError("redis down")

    pool = hot_pool(1, 2)
    mirror = RedisMirror(DeadRedis(), clock=Clock())

    assert await mirror.ping() is False
    await ban_first_proxy(pool)
    assert await mirror.sync(pool) is False  # без исключения
    assert await pool.acquire() is not None  # пул работает на своём состоянии
