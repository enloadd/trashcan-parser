"""Пул прокси: горячий слайс, метрики, выбивание.

Правило одно: в работу уходит только горячий прокси — проверенный нашей пробой (health.py) и не выбитый.
Непроверенные (свежие из БД) и выбитые ждут пробы. Здесь только политика, без I/O:
acquire/report ничего не блокируют и не ходят ни в БД, ни в Redis.
"""
from __future__ import annotations

import asyncio
import random
import time
from collections import Counter
from collections.abc import Callable, Iterable

from ..core.models import KIND_OK, PROXY_FAULT_KINDS
from .base import NoProxyAvailable, Outcome
from .models import Proxy, ProxyState

POLL_S = 0.02  # пауза, когда свободного горячего прокси нет; ждущие опрашивают пул, никого не блокируя


class Pool:
    def __init__(
        self,
        proxies: Iterable[Proxy] = (),
        *,
        max_in_flight: int = 8,
        acquire_timeout_s: float = 30.0,
        ban_cooldown_s: float = 300.0,
        fault_reprobe_s: float = 5.0,
        fault_pause_s: float = 3.0,
        max_fail_streak: int = 3,
        window_size: int = 20,
        min_window: int = 8,
        max_error_rate: float = 0.5,
        hot_ttl_s: float = 120.0,
        probe_interval_s: float = 30.0,
        probe_max_backoff_s: float = 900.0,
        clock: Callable[[], float] = time.time,
        rng: random.Random | None = None,
    ) -> None:
        self._states: list[ProxyState] = []
        self._index: dict[str, ProxyState] = {}
        self._max_in_flight = max_in_flight
        self._acquire_timeout_s = acquire_timeout_s
        self._ban_cooldown_s = ban_cooldown_s
        self._fault_reprobe_s = fault_reprobe_s
        self._fault_pause_s = fault_pause_s
        self._max_fail_streak = max_fail_streak
        self._window_size = window_size
        self._min_window = min_window
        self._max_error_rate = max_error_rate
        self._hot_ttl_s = hot_ttl_s
        self._probe_interval_s = probe_interval_s
        self._probe_max_backoff_s = probe_max_backoff_s
        self._clock = clock
        self._rng = rng or random.Random()
        self.evictions: Counter[str] = Counter()  # по причинам: ban / fault / probe / shared
        self.probes_ok = 0
        self._pending_evictions: list[tuple[str, float]] = []  # (fp, cooldown_until) — на выгрузку в Redis
        self.load(proxies)

    def __len__(self) -> int:
        return len(self._states)

    def hot_count(self) -> int:
        now = self._now()
        return sum(1 for state in self._states if self._is_hot(state, now))

    def available(self) -> int:
        now = self._now()
        return sum(
            1
            for state in self._states
            if self._is_hot(state, now) and state.cooldown_until <= now and state.in_flight < self._max_in_flight
        )

    def snapshot(self) -> list[ProxyState]:
        return list(self._states)

    def _now(self) -> float:
        return self._clock()

    def _is_hot(self, state: ProxyState, now: float) -> bool:
        """Горячий, пока живость подтверждалась не позже hot_ttl_s назад — слайс не протухает молча."""
        return state.hot and not state.removed and now - state.last_check <= self._hot_ttl_s

    # ---- выдача -----------------------------------------------------------------------------------------

    async def acquire(self, *, exclude: frozenset[str] = frozenset(), scheme: str = "") -> Proxy:
        # Дедлайн ожидания — по реальным часам: это про то, сколько ждёт вызывающий, а не про состояние пула.
        deadline = time.monotonic() + self._acquire_timeout_s
        while True:
            state = self._pick(exclude, scheme)
            if state is not None:
                state.in_flight += 1
                return state.proxy
            if time.monotonic() >= deadline:
                raise NoProxyAvailable(self._shortage(exclude, scheme))
            await asyncio.sleep(POLL_S)

    def _shortage(self, exclude: frozenset[str], scheme: str) -> str:
        now = self._now()
        cooling = sum(1 for state in self._states if state.cooldown_until > now)
        busy = sum(1 for state in self._states if self._is_hot(state, now) and state.in_flight >= self._max_in_flight)
        return (
            f"нет свободного горячего прокси: всего {len(self._states)}, горячих {self.hot_count()}, "
            f"в cooldown {cooling}, заняты до предела {busy}"
            + (f", исключено {len(exclude)}" if exclude else "")
            + (f", схема {scheme}" if scheme else "")
        )

    def _pick(self, exclude: frozenset[str], scheme: str) -> ProxyState | None:
        now = self._now()
        https_only = scheme == "https"
        candidates = [
            state
            for state in self._states
            if self._is_hot(state, now)
            and state.cooldown_until <= now
            and state.in_flight < self._max_in_flight
            and state.proxy.fp not in exclude
            and not (https_only and state.https_ok is False)
        ]
        if not candidates:
            return None
        # «сила двух случайных»: быстрые получают больше трафика, но нагрузка не ссыпается на одного лучшего
        pair = candidates if len(candidates) <= 2 else self._rng.sample(candidates, 2)
        return min(pair, key=self._score)

    @staticmethod
    def _score(state: ProxyState) -> float:
        # Мягкий штраф за ошибки: сильный заставил бы свитчер избегать сомнительного прокси,
        # и серия сбоев никогда не доросла бы до выбивания.
        latency = state.latency_p50 or state.proxy.latency_ms or 1000.0
        # Проба на echo-эндпоинте не гарантирует работу с реальной целью (вживую ~45% первых попыток
        # через только что проверенные прокси падают). Прокси, который уже возит боевые запросы, доверяем больше.
        trust = 0.7 if state.ok >= 5 else 1.0
        return latency * trust * (1 + 0.5 * state.error_rate) * (1 + 0.15 * state.in_flight)

    # ---- отчёт о запросе ---------------------------------------------------------------------------------

    async def report(
        self,
        proxy: Proxy | None,
        outcome: Outcome,
        *,
        error_kind: str = KIND_OK,
        latency_ms: float = 0.0,
        http_status: int = 0,
        scheme: str = "",
    ) -> None:
        if proxy is None:
            return
        state = self._index.get(proxy.fp)
        if state is None:  # прокси уже убран перезагрузкой БД — отчёт не нужен
            return
        state.in_flight = max(0, state.in_flight - 1)
        state.total += 1
        now = self._now()
        if outcome is Outcome.OK:
            state.ok += 1
            state.http_4xx += 1 if 400 <= http_status < 500 else 0
            state.fail_streak = 0
            state.last_check = state.last_ok_at = now
            state.cooldown_until = 0.0
            state.next_probe_at = max(state.next_probe_at, now + self._hot_ttl_s / 2)  # боевой успех заменяет пробу
            state._window.append(False)
            if scheme == "https":
                state.https_ok = True
            if latency_ms:
                state.add_latency(latency_ms)
        elif outcome is Outcome.BAN:
            state.ban += 1
            state._window.append(True)
            self._evict(state, self._ban_cooldown_s, "ban", now)  # мгновенно: хост отверг этот прокси
        elif outcome is Outcome.FAIL and error_kind in PROXY_FAULT_KINDS:
            state.fail += 1
            state.fail_streak += 1
            state._window.append(True)
            chronic = len(state._window) >= self._min_window and state.error_rate > self._max_error_rate
            if state.fail_streak >= self._max_fail_streak or chronic:
                # Не минута в cooldown, а короткая пауза до пробы: боевые прокси флакают по-запросно
                # (вживую сбой размазан по пулу, а не сидит на «плохих»), и долгое выбивание выкашивает слайс.
                # Мёртвого отбивает сама проба — с backoff; живой возвращается за секунды.
                self._evict(state, self._fault_reprobe_s, "fault", now)
            else:
                state.cooldown_until = now + self._fault_pause_s  # первый сбой: короткая пауза, новых запросов не даём
        else:  # NEUTRAL: 5xx хоста, наши локальные сбои
            state.http_5xx += 1 if http_status >= 500 else 0
            state._window.append(False)
        self._forget_if_removed(state)

    def _evict(self, state: ProxyState, cooldown_s: float, reason: str, now: float) -> None:
        state.cooldown_until = max(state.cooldown_until, now + cooldown_s)
        # Не max с прежним next_probe_at: после пробы он стоит на +hot_ttl/2, и выбитый ждал бы минуту вместо паузы.
        state.next_probe_at = state.cooldown_until  # обратно только через пробу
        self._pending_evictions.append((state.proxy.fp, state.cooldown_until))
        if state.hot:
            state.hot = False
            self.evictions[reason] += 1

    # ---- итоги проб (вызывает health.py) ----------------------------------------------------------------

    def due_for_probe(self) -> list[ProxyState]:
        now = self._now()
        return [state for state in self._states if not state.removed and state.next_probe_at <= now]

    def probe_ok(self, state: ProxyState, latency_ms: float, https_ok: bool | None) -> None:
        now = self._now()
        if state.removed:
            return
        if state.cooldown_until > now:  # выбит, пока шла проба (бан/сбой): результат опоздал, назад — только после cooldown
            state.next_probe_at = state.cooldown_until
            return
        state.hot = True
        state.probe_fail_streak = 0
        state.fail_streak = 0
        state._window.clear()
        state.cooldown_until = 0.0
        state.last_check = now
        state.next_probe_at = now + self._hot_ttl_s / 2
        if https_ok is not None:
            state.https_ok = https_ok
        state.add_latency(latency_ms)
        self.probes_ok += 1

    def probe_failed(self, state: ProxyState, *, demote: bool) -> None:
        """demote=False, когда есть подозрение на отказ самого эндпоинта проб: горячих не трогаем."""
        now = self._now()
        state.probe_fail_streak += 1
        backoff = min(self._probe_interval_s * 2 ** (state.probe_fail_streak - 1), self._probe_max_backoff_s)
        state.next_probe_at = now + backoff
        # Недавний боевой успех весит больше провала пробы: эндпоинт проб мог заблокировать выходной IP.
        if state.hot and demote and now - state.last_ok_at > 2 * self._probe_interval_s:
            state.hot = False
            self.evictions["probe"] += 1

    # ---- синхронизация -----------------------------------------------------------------------------------

    def load(self, proxies: Iterable[Proxy]) -> tuple[int, int]:
        """Сверяет пул с выгрузкой «рабочих» из БД. Возвращает (добавлено, убрано).

        Новые попадают непроверенными — горячими они станут только после пробы. Пропавшие из БД
        сразу выбывают из работы; in-flight запросы через них дорабатывают, потом запись удаляется.
        """
        fresh = {proxy.fp: proxy for proxy in proxies}
        added = removed = 0
        for state in list(self._states):
            replacement = fresh.get(state.proxy.fp)
            same_endpoint = replacement is not None and replacement.url == state.proxy.url
            if not same_endpoint:
                removed += 1
                state.hot = False
                state.removed = True  # в _index остаётся, пока идёт in-flight запрос: отчёт должен найтись
                self._forget_if_removed(state)
            else:
                state.proxy = replacement
        for fp, proxy in fresh.items():
            existing = self._index.get(fp)
            if existing is None:  # убранный, но ещё не забытый (in-flight) не добавляем повторно: вернётся следующей сверкой
                state = ProxyState(proxy, window_size=self._window_size)
                self._index[fp] = state
                self._states.append(state)
                added += 1
        return added, removed

    def take_evictions(self) -> list[tuple[str, float]]:
        """Выбивания, ещё не отправленные в Redis (забирает redis_mirror)."""
        evictions, self._pending_evictions = self._pending_evictions, []
        return evictions

    def apply_shared_cooldowns(self, active: dict[str, float]) -> int:
        """Cooldown/баны, выставленные другими нодами (fp → until). Возвращает сколько записей затронуто."""
        touched = 0
        for fp, until in active.items():
            state = self._index.get(fp)
            if state is None or until <= state.cooldown_until:
                continue
            state.cooldown_until = until
            state.next_probe_at = max(state.next_probe_at, until)
            if state.hot:
                state.hot = False
                self.evictions["shared"] += 1
            touched += 1
        return touched

    def metrics(self) -> dict[str, dict[str, object]]:
        return {state.proxy.fp: state.metrics() for state in self._states}

    def describe(self) -> str:
        cooling = sum(1 for state in self._states if state.cooldown_until > self._now())
        evicted = " ".join(f"{reason}={count}" for reason, count in self.evictions.most_common())
        return (
            f"Пул: {len(self._states)} прокси, горячих {self.hot_count()}, в cooldown {cooling}"
            + (f"; выбито за прогон: {evicted}" if evicted else "")
        )

    def _forget_if_removed(self, state: ProxyState) -> None:
        if state.removed and state.in_flight == 0:
            if state in self._states:
                self._states.remove(state)
            self._index.pop(state.proxy.fp, None)


class DirectPool:
    """Напрямую, без прокси. Только локальные тесты и `trashcan run --direct`: в бою светит свой IP."""

    def __len__(self) -> int:
        return 0

    def hot_count(self) -> int:
        return 0

    async def acquire(self, *, exclude: frozenset[str] = frozenset(), scheme: str = "") -> None:
        return None

    async def report(
        self,
        proxy: Proxy | None,
        outcome: Outcome,
        *,
        error_kind: str = KIND_OK,
        latency_ms: float = 0.0,
        http_status: int = 0,
        scheme: str = "",
    ) -> None:
        return None
