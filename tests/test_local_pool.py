"""Пул в памяти: round-robin мимо охлаждённых, метрики по вине прокси."""
from __future__ import annotations

import pytest

from trashcan_parser.core.models import KIND_CONNECT, KIND_LOCAL, KIND_PROXY, KIND_TIMEOUT
from trashcan_parser.proxy.base import NoProxyAvailable, Outcome
from trashcan_parser.proxy.local_pool import DirectPool, LocalPool
from trashcan_parser.proxy.models import Proxy

PROXIES = [Proxy(fp=str(i), ip=f"10.0.0.{i}", port=1080, type="socks5") for i in range(3)]


async def test_round_robin_over_all_proxies():
    pool = LocalPool(PROXIES)
    picked = [await pool.acquire() for _ in range(6)]
    assert picked == PROXIES * 2
    assert len(pool) == 3 and pool.available() == 3


async def test_in_flight_limit_per_proxy():
    pool = LocalPool(PROXIES[:1], max_in_flight=2, acquire_timeout_s=0.02)
    await pool.acquire()
    await pool.acquire()
    with pytest.raises(NoProxyAvailable):
        await pool.acquire()  # единственный прокси занят двумя запросами
    await pool.report(PROXIES[0], Outcome.OK)
    assert (await pool.acquire()) is PROXIES[0]


async def test_ban_cools_proxy_down_immediately_and_ok_revives():
    pool = LocalPool(PROXIES[:1], ban_cooldown_s=60.0, acquire_timeout_s=0.02)
    proxy = await pool.acquire()
    await pool.report(proxy, Outcome.BAN)

    assert pool.available() == 0
    with pytest.raises(NoProxyAvailable):
        await pool.acquire()

    pool.snapshot()[0].cooldown_until = 0.0  # остыло
    proxy = await pool.acquire()
    await pool.report(proxy, Outcome.OK)
    state = pool.snapshot()[0]
    assert (state.ok, state.ban, state.fail_streak, state.error_rate) == (1, 1, 0, 0.5)


async def test_proxy_faults_put_proxy_in_cooldown_after_streak():
    pool = LocalPool(PROXIES[:1], max_fail_streak=3, failure_cooldown_s=60.0)
    for kind in (KIND_TIMEOUT, KIND_PROXY, KIND_CONNECT):
        proxy = await pool.acquire()
        await pool.report(proxy, Outcome.FAIL, error_kind=kind)

    state = pool.snapshot()[0]
    assert (state.fail, state.fail_streak, state.error_rate) == (3, 3, 1.0)
    assert pool.available() == 0


async def test_non_proxy_faults_do_not_blame_proxy():
    """5xx хоста или наши локальные ресурсы — не вина прокси: штраф не растёт."""
    pool = LocalPool(PROXIES[:1], max_fail_streak=2)
    for kind in (KIND_LOCAL, "error", KIND_LOCAL):
        proxy = await pool.acquire()
        await pool.report(proxy, Outcome.NEUTRAL, error_kind=kind)

    state = pool.snapshot()[0]
    assert (state.fail, state.fail_streak, state.in_flight) == (0, 0, 0)
    assert pool.available() == 1


async def test_latency_p50_updates():
    pool = LocalPool(PROXIES[:1])
    for ms in (100.0, 300.0, 200.0):
        proxy = await pool.acquire()
        await pool.report(proxy, Outcome.OK, latency_ms=ms)

    assert pool.snapshot()[0].latency_p50 == 200.0


async def test_empty_pool_never_hands_out_a_proxy():
    pool = LocalPool([], acquire_timeout_s=0.01)
    with pytest.raises(NoProxyAvailable):
        await pool.acquire()


async def test_direct_pool_means_no_proxy():
    pool = DirectPool()
    assert await pool.acquire() is None
    await pool.report(None, Outcome.OK)  # no-op, не падает
