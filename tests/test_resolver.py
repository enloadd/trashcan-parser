"""Движок резолва: повтор через другой прокси, ротация при бане, подтверждение пустой страницы."""
from __future__ import annotations

import pytest
from fakes import Clock, FakeTransport, always, by_proxy, failure, hot_pool, media_page, page, state_of

from trashcan_parser.adapters.registry import Registry
from trashcan_parser.adapters.slap import SlapAdapter
from trashcan_parser.core.models import Response, ResolveResult, Status
from trashcan_parser.core.resolver import Resolver
from trashcan_parser.proxy.base import NoProxyAvailable

URL = "http://target.test/go"
P1, P2, P3, P4 = "10.0.0.1:1080", "10.0.0.2:1080", "10.0.0.3:1080", "10.0.0.4:1080"


def make_resolver(pool, handler, *, registry=None, **overrides) -> tuple[Resolver, FakeTransport]:
    transport = FakeTransport(handler)
    return Resolver(transport, registry or Registry(SlapAdapter()), pool, **overrides), transport


def summarize(result: ResolveResult) -> list[tuple]:
    return [(attempt.proxy, attempt.status, attempt.error_kind) for attempt in result.attempts]


async def test_timeout_is_retried_on_another_proxy():
    resolver, _ = make_resolver(hot_pool(1, 2), by_proxy({"p1": failure, "p2": media_page}))
    result = await resolver.resolve(URL)

    assert result.status is Status.OK and [link.url for link in result.media] == ["https://cdn.test/a.jpg"]
    assert summarize(result) == [(P1, "error", "timeout"), (P2, "ok", "ok")]
    assert (result.requests, result.proxy) == (2, P2)


async def test_never_same_proxy_twice_and_stops_at_max_attempts():
    resolver, transport = make_resolver(hot_pool(1, 2, 3, 4), always(failure), max_attempts=3)
    result = await resolver.resolve(URL)
    used = [attempt.proxy for attempt in result.attempts]

    assert result.status is Status.ERROR
    assert len(used) == 3 and len(set(used)) == 3  # три разных прокси — какой именно первым, выбирает свитчер
    assert set(used) <= {P1, P2, P3, P4}
    assert len(transport.calls) == 3 and result.requests == 3


async def test_404_is_final_without_retry():
    resolver, transport = make_resolver(hot_pool(1, 2), lambda proxy, url: page(url, "Not Found", status=404))
    result = await resolver.resolve(URL)

    assert (result.status, result.error) == (Status.DEAD, "http 404")
    assert len(result.attempts) == 1 and len(transport.calls) == 1


async def test_empty_page_is_confirmed_by_second_proxy_before_dead():
    """Пустая страница могла опустеть в дороге: DEAD ставится, только если второй прокси увидел то же."""
    resolver, transport = make_resolver(hot_pool(1, 2), lambda proxy, url: page(url, "", status=200))
    result = await resolver.resolve(URL)

    assert (result.status, result.error) == (Status.DEAD, "empty page")
    assert [attempt.status for attempt in result.attempts] == ["dead", "dead"]
    assert len(transport.calls) == 2  # третьего подтверждения нет


async def test_empty_page_with_media_on_second_proxy_is_ok():
    resolver, _ = make_resolver(hot_pool(1, 2), by_proxy({"p1": lambda url: page(url, "", status=200), "p2": media_page}))
    result = await resolver.resolve(URL)

    assert result.status is Status.OK and len(result.attempts) == 2


async def test_ban_rotates_proxy_evicts_it_and_closes_its_session():
    clock = Clock()
    pool = hot_pool(1, 2, clock=clock)
    resolver, transport = make_resolver(pool, by_proxy({"p1": lambda url: page(url, "Forbidden", status=403), "p2": media_page}))
    result = await resolver.resolve(URL)

    assert result.status is Status.OK and summarize(result) == [(P1, "banned", "ok"), (P2, "ok", "ok")]
    assert (state_of(pool, 1).hot, pool.evictions["ban"], state_of(pool, 1).cooldown_until) == (False, 1, clock.now + 300.0)
    assert transport.dropped == ["p1"]
    with pytest.raises(NoProxyAvailable):
        await pool.acquire(exclude=frozenset({"p2"}))  # забаненный больше не выдаётся


async def test_server_error_is_retried_and_not_blamed_on_proxy():
    pool = hot_pool(1, 2)
    resolver, _ = make_resolver(pool, by_proxy({"p1": lambda url: page(url, "Service Unavailable", status=503), "p2": lambda url: page(url, "Not Found", status=404)}))
    result = await resolver.resolve(URL)

    assert summarize(result) == [(P1, "error", "server"), (P2, "dead", "ok")]
    assert (state_of(pool, 1).fail, state_of(pool, 1).http_5xx, state_of(pool, 1).hot) == (0, 1, True)


async def test_local_failure_is_not_retried():
    """Кривой редирект — наша сторона, другой прокси не поможет."""
    resolver, transport = make_resolver(hot_pool(1, 2), lambda proxy, url: Response(url=url, status=302, location="http://[::1"))
    result = await resolver.resolve(URL)

    assert result.status is Status.ERROR and result.error_kind == "local"
    assert len(result.attempts) == 1 and len(transport.calls) == 1


async def test_returns_last_result_when_no_other_proxy_left():
    resolver, _ = make_resolver(hot_pool(1), always(failure), max_attempts=3)
    result = await resolver.resolve(URL)  # не бросает: повторить нечем, отдаём последний вердикт

    assert result.status is Status.ERROR and len(result.attempts) == 1


async def test_adapter_crash_is_local_error_without_retry():
    class CrashAdapter:
        hosts = ()

        async def resolve(self, ctx, url):
            raise RuntimeError("adapter bug")

    pool = hot_pool(1, 2)
    resolver, _ = make_resolver(pool, always(failure), registry=Registry(CrashAdapter()))
    result = await resolver.resolve(URL)

    assert (result.status, result.error_kind) == (Status.ERROR, "local")
    assert "RuntimeError: adapter bug" in result.error and len(result.attempts) == 1
    assert state_of(pool, 1).fail == 0  # баг наш — прокси не оштрафован


async def test_attempts_are_stored_with_the_record():
    resolver, _ = make_resolver(hot_pool(1, 2), by_proxy({"p1": failure, "p2": media_page}))
    stored = (await resolver.resolve(URL)).to_dict()

    assert [attempt["proxy"] for attempt in stored["attempts"]] == [P1, P2]
    assert stored["attempts"][0]["error_kind"] == "timeout" and stored["attempts"][1]["hops"] == 1
