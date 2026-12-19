"""Пул: в работу уходят только горячие; метрики по каждому запросу; выбивание банов и сбоев; слайс не протухает."""
from __future__ import annotations

import random

import pytest
from fakes import Clock, make_pool, make_proxy, state_of

from trashcan_parser.core.models import KIND_CONNECT, KIND_LOCAL, KIND_PROXY, KIND_TIMEOUT
from trashcan_parser.proxy.base import NoProxyAvailable, Outcome
from trashcan_parser.proxy.pool import Pool


async def test_unverified_proxies_are_never_handed_out():
    """Свежие из БД мы ещё не проверяли: в работу не идут, пока пул не прогрет пробами."""
    pool = make_pool(make_proxy(1), make_proxy(2))

    assert (len(pool), pool.hot_count()) == (2, 0)
    with pytest.raises(NoProxyAvailable, match="горячих 0"):
        await pool.acquire()


async def test_probe_success_makes_proxy_hot_and_occupies_a_slot():
    pool = make_pool(make_proxy(1))
    pool.probe_ok(state_of(pool, 1), 120.0, True)

    assert (pool.hot_count(), pool.available()) == (1, 1)
    assert await pool.acquire() == make_proxy(1)
    assert state_of(pool, 1).in_flight == 1  # слот занят, но запас max_in_flight ещё есть


async def test_hot_expires_without_confirmation():
    """Горячий слайс не протухает молча: без подтверждения живости дольше hot_ttl прокси не выдаётся."""
    clock = Clock()
    pool = make_pool(make_proxy(1), make_proxy(2), clock=clock, hot_ttl_s=120.0)
    for state in pool.snapshot():
        pool.probe_ok(state, 100.0, True)
    clock.advance(119.0)
    assert pool.hot_count() == 2
    clock.advance(2.0)

    assert pool.hot_count() == 0
    with pytest.raises(NoProxyAvailable, match="горячих 0"):
        await pool.acquire()


async def test_real_success_keeps_proxy_hot_and_postpones_probe():
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock, hot_ttl_s=120.0)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    clock.advance(100.0)
    proxy = await pool.acquire()
    await pool.report(proxy, Outcome.OK, latency_ms=250.0, http_status=200, scheme="https")
    state = state_of(pool, 1)
    assert state.last_check == clock.now and state.next_probe_at == clock.now + 60  # боевой успех заменяет пробу
    clock.advance(100.0)

    assert pool.hot_count() == 1


async def test_ban_evicts_instantly_and_is_published_for_other_nodes():
    clock = Clock()
    pool = make_pool(make_proxy(1), make_proxy(2), clock=clock, ban_cooldown_s=300.0)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    proxy = await pool.acquire()
    await pool.report(proxy, Outcome.BAN, http_status=403, scheme="https")
    state = state_of(pool, 1)

    assert (state.hot, state.ban, state.in_flight) == (False, 1, 0)
    assert state.cooldown_until == clock.now + 300 and state.next_probe_at == state.cooldown_until  # назад — только через пробу
    assert pool.evictions == {"ban": 1}
    assert pool.take_evictions() == [("p1", clock.now + 300)] and pool.take_evictions() == []
    with pytest.raises(NoProxyAvailable):
        await pool.acquire()


async def test_late_probe_result_does_not_revive_banned_proxy():
    """Бан пришёл, пока шла проба: её запоздалый успех не должен вернуть прокси в работу."""
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    proxy = await pool.acquire()
    await pool.report(proxy, Outcome.BAN)
    state = state_of(pool, 1)

    pool.probe_ok(state, 90.0, True)  # результат пробы, стартовавшей до бана

    assert state.hot is False and state.next_probe_at == state.cooldown_until and pool.hot_count() == 0


async def test_first_fault_pauses_then_streak_evicts():
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock, fault_pause_s=3.0, max_fail_streak=3, fault_reprobe_s=5.0)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    state = state_of(pool, 1)
    in_flight = [await pool.acquire() for _ in range(3)]  # три запроса уже летели через прокси
    await pool.report(in_flight[0], Outcome.FAIL, error_kind=KIND_TIMEOUT)
    assert state.hot is True and state.cooldown_until == clock.now + 3.0  # первый сбой: короткая пауза, новых запросов не даём
    with pytest.raises(NoProxyAvailable):
        await pool.acquire()
    await pool.report(in_flight[1], Outcome.FAIL, error_kind=KIND_CONNECT)
    assert state.hot is True
    await pool.report(in_flight[2], Outcome.FAIL, error_kind=KIND_PROXY)

    assert state.hot is False and (state.cooldown_until, state.next_probe_at) == (clock.now + 5.0, clock.now + 5.0)
    assert (state.fail, state.fail_streak, pool.evictions["fault"]) == (3, 3, 1)


async def test_evicted_proxy_returns_through_a_probe_not_after_a_long_cooldown():
    """Боевые прокси флакают по-запросно: выбитый за серию сбоев не сидит минуту, а через паузу идёт на пробу.
    Проба пройдена — сразу в работе; провалена — остаётся вне игры с backoff."""
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock, fault_pause_s=0.0, fault_reprobe_s=5.0)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    for _ in range(3):
        await pool.report(await pool.acquire(), Outcome.FAIL, error_kind=KIND_TIMEOUT)
    state = state_of(pool, 1)

    clock.advance(4.0)
    pool.probe_ok(state, 400.0, True)  # проба, стартовавшая до истечения паузы
    assert state.hot is False  # назад — не раньше, чем через назначенную пробу

    clock.advance(1.0)
    pool.probe_ok(state, 300.0, True)

    assert (state.hot, state.fail_streak, pool.hot_count()) == (True, 0, 1)


async def test_evicted_proxy_failing_its_reprobe_stays_out_with_backoff():
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock, fault_pause_s=0.0, fault_reprobe_s=5.0)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    for _ in range(3):
        await pool.report(await pool.acquire(), Outcome.FAIL, error_kind=KIND_TIMEOUT)
    state = state_of(pool, 1)

    pool.probe_failed(state, demote=True)

    assert (state.hot, state.next_probe_at) == (False, clock.now + 30.0)  # мёртвый отбивается пробой, а не таймаутами боевых запросов


async def test_success_resets_streak_and_cooldown():
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock, fault_pause_s=0.0)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    await pool.report(await pool.acquire(), Outcome.FAIL, error_kind=KIND_TIMEOUT)
    await pool.report(await pool.acquire(), Outcome.OK, latency_ms=200.0)
    state = state_of(pool, 1)

    assert (state.fail_streak, state.cooldown_until, state.latency_p50) == (0, 0.0, 150.0)
    assert (state.error_rate, pool.hot_count()) == (0.5, 1)


async def test_chronic_error_rate_evicts_even_without_a_streak():
    """Серия не сплошная, но 4 из 5 запросов упали — прокси деградировал."""
    pool = make_pool(make_proxy(1), window_size=10, min_window=5, max_error_rate=0.5, fault_pause_s=0.0, max_fail_streak=100)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    for kind in (KIND_TIMEOUT, "ok", KIND_TIMEOUT, KIND_TIMEOUT, KIND_TIMEOUT):
        await pool.report(await pool.acquire(), Outcome.OK if kind == "ok" else Outcome.FAIL, error_kind=kind)
    state = state_of(pool, 1)

    assert state.hot is False and pool.evictions["fault"] == 1 and state.error_rate == 0.8


async def test_metrics_buckets_per_request():
    """Успех / 4xx / 5xx / timeout / ban — у каждого своя цифра; латентность и время подтверждения обновляются."""
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock, fault_pause_s=0.0)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    requests = [
        (Outcome.OK, "ok", 200),
        (Outcome.OK, "ok", 404),  # страница мертва, но прокси довёл ответ
        (Outcome.NEUTRAL, "server", 503),  # 5xx хоста — не вина прокси
        (Outcome.FAIL, KIND_TIMEOUT, 0),
        (Outcome.BAN, "ok", 403),
    ]
    for outcome, kind, status in requests:
        await pool.report(await pool.acquire(), outcome, error_kind=kind, http_status=status, latency_ms=100.0)
    state = state_of(pool, 1)

    assert (state.ok, state.http_4xx, state.http_5xx, state.fail, state.ban, state.total) == (2, 1, 1, 1, 1, 5)
    assert (state.latency_p50, state.last_ok_at, state.last_check) == (100.0, clock.now, clock.now)


async def test_faults_not_blamed_on_proxy_do_not_touch_streak():
    pool = make_pool(make_proxy(1), fault_pause_s=0.0)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    for outcome, kind in ((Outcome.NEUTRAL, KIND_LOCAL), (Outcome.NEUTRAL, "server"), (Outcome.FAIL, KIND_LOCAL)):
        await pool.report(await pool.acquire(), outcome, error_kind=kind, http_status=503 if kind == "server" else 0)
    state = state_of(pool, 1)

    assert (state.fail, state.fail_streak, state.hot, state.http_5xx) == (0, 0, True, 1)


async def test_in_flight_cap_per_proxy():
    pool = make_pool(make_proxy(1), max_in_flight=2)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    acquired = [await pool.acquire() for _ in range(2)]

    assert pool.available() == 0
    with pytest.raises(NoProxyAvailable, match="заняты до предела 1"):
        await pool.acquire()
    await pool.report(acquired[0], Outcome.OK)
    assert pool.available() == 1


async def test_switcher_takes_faster_proxy_first_and_slower_when_fast_is_busy():
    pool = make_pool(make_proxy(1), make_proxy(2), max_in_flight=2)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    pool.probe_ok(state_of(pool, 2), 5000.0, True)

    picked = [await pool.acquire() for _ in range(4)]

    assert [proxy.fp for proxy in picked] == ["p1", "p1", "p2", "p2"]  # быстрый занят до предела — очередь уходит медленному
    with pytest.raises(NoProxyAvailable):
        await pool.acquire()


async def test_switcher_does_not_hammer_the_fastest_proxy():
    """Из многих горячих быстрый не получает весь трафик: «сила двух случайных» распределяет нагрузку."""
    pool = make_pool(*(make_proxy(n) for n in range(1, 21)), rng=random.Random(7))
    for state in pool.snapshot():
        pool.probe_ok(state, 100.0 * int(state.proxy.fp[1:]), True)
    picks = []
    for _ in range(400):
        proxy = await pool.acquire()
        picks.append(int(proxy.fp[1:]))
        await pool.report(proxy, Outcome.OK)

    assert picks.count(1) / len(picks) < 0.25  # самый быстрый — не больше четверти трафика
    assert sum(picks) / len(picks) < 10.5  # средняя latency ниже случайного выбора (средний номер 10.5)


async def test_switcher_prefers_proxy_proven_by_real_traffic():
    """Проба не гарантирует работу с целью: прокси, который уже возит боевые запросы, берётся раньше непроверенного в бою."""
    pool = make_pool(make_proxy(1), make_proxy(2), fault_pause_s=0.0)
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    pool.probe_ok(state_of(pool, 2), 130.0, True)
    for _ in range(5):
        await pool.report(await pool.acquire(exclude=frozenset({"p1"})), Outcome.OK)

    picks = []
    for _ in range(10):
        proxy = await pool.acquire()
        picks.append(proxy.fp)
        await pool.report(proxy, Outcome.OK)

    assert set(picks) == {"p2"}  # 130 мс с боевой историей выигрывают у 100 мс без неё


async def test_https_incapable_proxy_is_skipped_for_https_urls():
    pool = make_pool(make_proxy(1))
    pool.probe_ok(state_of(pool, 1), 100.0, False)  # жив, но CONNECT не умеет

    with pytest.raises(NoProxyAvailable, match="схема https"):
        await pool.acquire(scheme="https")
    assert await pool.acquire(scheme="http") == make_proxy(1)


async def test_acquire_never_returns_excluded_proxy():
    pool = make_pool(make_proxy(1))
    pool.probe_ok(state_of(pool, 1), 100.0, True)

    with pytest.raises(NoProxyAvailable, match="исключено 1"):
        await pool.acquire(exclude=frozenset({"p1"}))


async def test_load_adds_new_unverified_and_drops_missing_after_in_flight():
    """Сверка с БД: новый ждёт пробы, пропавший не выдаётся, а запись убирается, когда доработает in-flight."""
    pool = make_pool(make_proxy(1), make_proxy(2))
    pool.probe_ok(state_of(pool, 1), 100.0, True)
    inflight = await pool.acquire()

    assert pool.load([make_proxy(2), make_proxy(3)]) == (1, 1)
    assert sorted(state.proxy.fp for state in pool.snapshot()) == ["p1", "p2", "p3"]
    assert pool.hot_count() == 0 and state_of(pool, 3).hot is False
    with pytest.raises(NoProxyAvailable):
        await pool.acquire()

    await pool.report(inflight, Outcome.OK)
    assert sorted(state.proxy.fp for state in pool.snapshot()) == ["p2", "p3"]
    assert pool.load([make_proxy(2), make_proxy(3)]) == (0, 0)  # идемпотентно


async def test_shared_cooldown_from_other_node_evicts_without_republishing():
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock)
    pool.probe_ok(state_of(pool, 1), 100.0, True)

    assert pool.apply_shared_cooldowns({"p1": clock.now + 120.0, "ghost": 1.0}) == 1
    state = state_of(pool, 1)

    assert (state.hot, state.cooldown_until, state.next_probe_at) == (False, clock.now + 120.0, clock.now + 120.0)
    assert pool.evictions == {"shared": 1} and pool.take_evictions() == []


def test_metrics_snapshot_carries_pool_fields():
    clock = Clock()
    pool = make_pool(make_proxy(1), clock=clock)
    pool.probe_ok(state_of(pool, 1), 100.0, True)

    snapshot = pool.metrics()["p1"]

    assert {"ip", "latency_p50", "error_rate", "fail_streak", "last_check", "cooldown_until", "ok", "ban", "fail"} <= snapshot.keys()
    assert snapshot["ip"] == "10.0.0.1" and snapshot["hot"] is True and snapshot["latency_p50"] == 100.0


def test_pool_with_duplicate_proxy_ids_keeps_one_record():
    """Один прокси из разных источников (тот же fp) не задваивается."""
    pool = Pool([make_proxy(1), make_proxy(1)], acquire_timeout_s=0.02)
    assert len(pool) == 1
