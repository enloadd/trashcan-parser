"""Health-checker: прогрев, выбивание деградов, резерв с backoff, защита от отказа эндпоинта проб, сверка с БД."""
from __future__ import annotations

import asyncio
import logging
import time

import pytest
from fakes import ECHO_URLS, Clock, FakeTransport, always, by_proxy, echo, failure, make_pool, make_proxy, page, state_of

from trashcan_parser.core.models import KIND_TIMEOUT, Response
from trashcan_parser.proxy.base import NoProxyAvailable, Outcome
from trashcan_parser.proxy.health import HealthChecker, IP_RE


def make_health(pool, transport, *, clock=None, **overrides) -> HealthChecker:
    options: dict = {"probe_urls": ECHO_URLS, "interval_s": 30.0, "clock": clock or Clock()}
    options.update(overrides)
    return HealthChecker(pool, transport, **options)


def test_probe_answer_must_contain_an_ip():
    assert IP_RE.search('{"ip":"203.0.113.7"}') and IP_RE.search("2001:db8::1\n") and IP_RE.search("2a01:4f8:1c17::1")
    assert not IP_RE.search("<html>It works!</html>") and not IP_RE.search("updated at 12:30:45") and not IP_RE.search("")


async def test_warm_up_probes_everything_and_returns_hot_count():
    clock = Clock()
    pool = make_pool(make_proxy(1), make_proxy(2), make_proxy(3), clock=clock)
    transport = FakeTransport(by_proxy({"p1": echo, "p2": echo}))
    health = make_health(pool, transport, clock=clock)

    hot = await health.warm_up(timeout_s=5.0)

    assert (hot, len(pool)) == (2, 3)
    dead = state_of(pool, 3)
    assert (dead.hot, dead.probe_fail_streak, dead.next_probe_at) == (False, 1, clock.now + 30.0)
    assert len(transport.calls) == 3  # по запросу на прокси: живые прошли с первой (HTTPS) пробы, мёртвый дальше не пробуется
    assert state_of(pool, 1).https_ok is True


async def test_http_only_proxy_is_hot_but_never_used_for_https():
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock)

    def handler(proxy, url):
        if url.startswith("http:"):
            return echo(url)
        return Response(url=url, status=403, content_type="text/html", body=b"forbidden")  # HTTPS не вышло, соединение живо

    health = make_health(pool, FakeTransport(handler), clock=clock)
    await health.warm_up(timeout_s=5.0)

    assert (pool.hot_count(), state_of(pool, 1).https_ok) == (1, False)
    with pytest.raises(NoProxyAvailable, match="схема https"):
        await pool.acquire(scheme="https")
    assert await pool.acquire(scheme="http") == make_proxy(1)


async def test_dead_proxy_costs_a_single_probe_per_round():
    """Таймаут или отказ соединения — сам прокси не отвечает: остальные эндпоинты пробовать бессмысленно."""
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock)
    transport = FakeTransport(always(failure))
    await make_health(pool, transport, clock=clock).probe_round()

    assert len(transport.calls) == 1


async def test_success_is_applied_before_the_round_finishes():
    """Горячие появляются по мере проб, а не после всего круга: иначе прогрев ждёт таймаутов всех мёртвых."""
    clock = Clock()
    pool = make_pool(make_proxy(1), make_proxy(2), clock=clock)

    async def handler(proxy, url):
        if proxy.fp == "p2":
            await asyncio.sleep(0.3)
        return echo(url)

    health = make_health(pool, FakeTransport(handler), clock=clock)
    round_task = asyncio.create_task(health.probe_round())
    await asyncio.sleep(0.1)
    assert state_of(pool, 1).hot is True and not round_task.done()
    await round_task
    assert pool.hot_count() == 2


async def test_web_server_that_is_not_a_proxy_stays_out():
    """Порт отвечает страницей без IP (обычный веб-сервер, «чёрная» заглушка) — прокси из него не выйдет."""
    pool = make_pool(make_proxy(1))
    health = make_health(pool, FakeTransport(lambda proxy, url: page(url, "<html><body>It works!</body></html>")))
    await health.warm_up(timeout_s=5.0)

    assert pool.hot_count() == 0 and health.stats["failed"] == 1


async def test_reserve_with_failing_probes_is_retried_with_backoff():
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock)
    health = make_health(pool, FakeTransport(always(failure)), clock=clock)

    for gap in (30.0, 60.0, 120.0, 240.0, 480.0, 900.0, 900.0):  # 30 с * 2^(провалы-1), потолок 900 с
        before = clock.now
        await health.probe_round()
        assert state_of(pool, 1).next_probe_at == before + gap
        clock.advance(gap)


async def test_hot_proxy_failing_its_recheck_is_demoted():
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    clock.advance(61.0)  # пора перепроверять
    health = make_health(pool, FakeTransport(always(failure)), clock=clock)

    await health.probe_round()

    assert (state_of(pool, 1).hot, pool.evictions["probe"]) == (False, 1)


async def test_recent_real_success_beats_a_failed_probe():
    """Эндпоинт проб мог заблокировать выходной IP: если боевые запросы через прокси только что проходили — не выбиваем."""
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    clock.advance(59.0)
    await pool.report(await pool.acquire(), Outcome.OK, scheme="https")  # боевой успех 6 секунд назад
    state_of(pool, 1).next_probe_at = 0.0  # принудительно в очередь на пробу
    clock.advance(6.0)
    health = make_health(pool, FakeTransport(always(failure)), clock=clock)

    await health.probe_round()

    assert (state_of(pool, 1).hot, pool.evictions["probe"]) == (True, 0)


async def test_mass_probe_failure_without_control_is_treated_as_endpoint_outage():
    """Падают все горячие и проверить эндпоинт нечем — горячих не выбиваем: боевые запросы сами рассудят."""
    clock = Clock()
    pool = make_pool(*(make_proxy(n) for n in range(1, 5)), clock=clock)
    for state in pool.snapshot():
        pool.probe_ok(state, 100.0, True)
    clock.advance(61.0)
    health = make_health(pool, FakeTransport(always(failure)), clock=clock)

    await health.probe_round()

    assert (pool.hot_count(), pool.evictions["probe"], health.stats["endpoint_suspect"]) == (4, 0, 1)


async def test_mass_probe_failure_with_healthy_control_demotes():
    clock = Clock()
    pool = make_pool(*(make_proxy(n) for n in range(1, 6)), clock=clock)
    for state in pool.snapshot():
        pool.probe_ok(state, 100.0, True)
    clock.advance(61.0)
    state_of(pool, 5).next_probe_at = clock.now + 1000.0  # пятый в этом круге не пробуется
    transport = FakeTransport(by_proxy({"p5": echo}))
    health = make_health(pool, transport, clock=clock)

    await health.probe_round()

    assert [state.hot for state in pool.snapshot()] == [False, False, False, False, True]
    assert pool.evictions["probe"] == 4
    assert ("p5", ECHO_URLS[0]) in transport.calls  # контрольный запрос пошёл


async def test_reload_replaces_pool_from_source():
    clock = Clock()
    pool = make_pool(make_proxy(9), clock=clock)
    source = {"proxies": [make_proxy(1), make_proxy(2)]}
    health = make_health(pool, FakeTransport(always(failure)), clock=clock, source=lambda: source["proxies"])

    await health.reload()
    assert sorted(state.proxy.fp for state in pool.snapshot()) == ["p1", "p2"]
    assert pool.hot_count() == 0  # новые — непроверенные

    source["proxies"] = [make_proxy(2), make_proxy(3)]
    await health.reload()
    assert sorted(state.proxy.fp for state in pool.snapshot()) == ["p2", "p3"]


async def test_warm_up_deadline_expires_but_round_finishes_in_background():
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock)

    async def slow(proxy, url):
        await asyncio.sleep(0.2)
        return echo(url)

    transport = FakeTransport(slow)
    health = make_health(pool, transport, clock=clock)

    assert await health.warm_up(timeout_s=0.05) == 0  # не дождались — конвейер стартует с тем, что есть

    stop = asyncio.Event()
    task = asyncio.create_task(health.run(stop))
    await asyncio.sleep(0.35)
    stop.set()
    await asyncio.wait_for(task, 2.0)

    assert pool.hot_count() == 1  # круг прогрева доехал в фоне...
    assert len(transport.calls) == 1  # ...и фоновый цикл его не продублировал


async def test_run_loop_survives_a_crashing_round_and_stops(caplog):
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock)

    async def boom(proxy, url):
        raise RuntimeError("probe exploded")

    transport = FakeTransport(boom)
    health = make_health(pool, transport, clock=clock, interval_s=30.0)
    stop = asyncio.Event()
    with caplog.at_level(logging.ERROR, logger="trashcan.health"):
        task = asyncio.create_task(health.run(stop))
        await asyncio.sleep(0.5)
        assert not task.done()  # круг упал — цикл жив
        stop.set()
        await asyncio.wait_for(task, 2.0)
    assert 2 <= len(transport.calls) <= 4  # после падения пошли новые круги — но не чаще MIN_WAKE_S, без раскрутки
    assert any("круг проб упал" in record.getMessage() for record in caplog.records)


async def test_run_loop_wakes_early_to_recheck_an_evicted_proxy():
    """Выбитый за сбои назначен на пробу через короткую паузу, а не через весь интервал: круг стартует к этому сроку.
    Часы реальные: проверяем именно ожидание, а не первый круг, который и так немедленный."""
    pool = make_pool(make_proxy(1), clock=time.time, fault_pause_s=0.0, fault_reprobe_s=0.3)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    for _ in range(3):
        await pool.report(await pool.acquire(), Outcome.FAIL, error_kind=KIND_TIMEOUT)
    assert pool.hot_count() == 0
    transport = FakeTransport(always(echo))
    health = make_health(pool, transport, clock=time.time, interval_s=30.0)
    stop = asyncio.Event()
    task = asyncio.create_task(health.run(stop))
    try:
        await asyncio.sleep(1.0)
    finally:
        stop.set()
        await asyncio.wait_for(task, 2.0)

    assert (pool.hot_count(), len(transport.calls)) == (1, 1)  # перепроверен через ~0.3 с, а не через 30


async def test_run_loop_sleeps_the_full_interval_when_nobody_awaits_a_probe():
    """Некого перепроверять — лишних кругов нет: пустые опросы пула ничего не стоят, но и не нужны."""
    pool = make_pool(make_proxy(1))
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    transport = FakeTransport(always(echo))
    health = make_health(pool, transport, interval_s=30.0)
    assert health._wake_delay() == 30.0
