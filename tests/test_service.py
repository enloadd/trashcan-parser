"""ProxyService: старт с прогревом, фон, остановка — на сценарном транспорте и источнике."""
from __future__ import annotations

import asyncio

from fakes import Clock, FakeTransport, by_proxy, echo, make_proxy

from trashcan_parser.core.config import Settings
from trashcan_parser.proxy.service import ProxyService


def make_service(transport, clock, **proxy):
    settings = Settings.model_validate({"proxy": {"db_path": "unused.db", "health_interval_s": 30.0, **proxy}})
    return ProxyService(settings, transport, source=lambda: [make_proxy(1), make_proxy(2)], clock=clock)


async def test_start_loads_proxies_warms_up_and_runs_background():
    clock = Clock()
    transport = FakeTransport(by_proxy({"p1": echo}))
    service = make_service(transport, clock)

    hot = await service.start()

    assert (hot, len(service.pool), service.pool.hot_count()) == (1, 2, 1)  # p2 пробу не прошёл — остался в резерве
    assert await service.pool.acquire() == make_proxy(1)
    await service.stop()
    assert service.mirror is None  # redis_url не задан — без зеркала


async def test_reload_from_source_happens_in_background_loop():
    clock = Clock()
    source = {"proxies": [make_proxy(1)]}
    transport = FakeTransport(by_proxy({"p1": echo, "p2": echo}))
    settings = Settings.model_validate(
        {"proxy": {"db_path": "unused.db", "health_interval_s": 0.02, "reload_interval_s": 0.0, "warmup_timeout_s": 2.0}}
    )
    service = ProxyService(settings, transport, source=lambda: source["proxies"], clock=clock)
    await service.start()
    source["proxies"] = [make_proxy(1), make_proxy(2)]
    await asyncio.sleep(0.1)
    await service.stop()

    assert sorted(state.proxy.fp for state in service.pool.snapshot()) == ["p1", "p2"]
    assert service.pool.hot_count() == 2 and service.health.stats["reloads"] >= 1
    assert "горячих 2" in service.describe()


async def test_warm_up_timeout_starts_with_what_is_ready():
    clock = Clock()

    async def slow(proxy, url):
        await asyncio.sleep(0.25)
        return echo(url)

    settings = Settings.model_validate({"proxy": {"db_path": "unused.db", "warmup_timeout_s": 0.05}})
    service = ProxyService(settings, FakeTransport(slow), source=lambda: [make_proxy(1), make_proxy(2)], clock=clock)

    hot = await service.start()  # не дождались — старт с пустым горячим слайсом, круг доезжает в фоне
    await asyncio.sleep(0.3)
    await service.stop()

    assert (hot, service.pool.hot_count()) == (0, 2)
