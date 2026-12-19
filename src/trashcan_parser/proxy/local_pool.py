"""Пул в памяти: round-robin мимо охлаждённых, метрики per-proxy. Health-checker и Redis — Фаза 1."""
from __future__ import annotations

import asyncio
import time
from collections.abc import Iterable

from ..core.models import KIND_OK, PROXY_FAULT_KINDS
from .base import NoProxyAvailable, Outcome
from .models import Proxy, ProxyState


class LocalPool:
    def __init__(
        self,
        proxies: Iterable[Proxy] = (),
        *,
        acquire_timeout_s: float = 30.0,
        failure_cooldown_s: float = 60.0,
        ban_cooldown_s: float = 300.0,
        max_fail_streak: int = 3,
        max_in_flight: int = 8,
    ) -> None:
        self._states = [ProxyState(proxy) for proxy in proxies]
        self._index = {state.proxy: state for state in self._states}
        self._cursor = 0
        self._acquire_timeout_s = acquire_timeout_s
        self._failure_cooldown_s = failure_cooldown_s
        self._ban_cooldown_s = ban_cooldown_s
        self._max_fail_streak = max_fail_streak
        self._max_in_flight = max_in_flight

    def __len__(self) -> int:
        return len(self._states)

    def snapshot(self) -> list[ProxyState]:
        return list(self._states)

    def available(self) -> int:
        now = time.monotonic()
        return sum(1 for state in self._states if state.cooldown_until <= now and state.in_flight < self._max_in_flight)

    async def acquire(self) -> Proxy:
        if not self._states:
            raise NoProxyAvailable("пустой пул: в БД нет прокси с нужным статусом")
        deadline = time.monotonic() + self._acquire_timeout_s
        while True:
            state = self._pick()
            if state is not None:
                state.in_flight += 1
                return state.proxy
            if time.monotonic() >= deadline:
                raise NoProxyAvailable("все прокси в cooldown или заняты")
            await asyncio.sleep(0.05)

    def _pick(self) -> ProxyState | None:
        now = time.monotonic()
        for offset in range(len(self._states)):
            index = (self._cursor + offset) % len(self._states)
            state = self._states[index]
            if state.cooldown_until <= now and state.in_flight < self._max_in_flight:
                self._cursor = (index + 1) % len(self._states)
                return state
        return None

    async def report(
        self, proxy: Proxy, outcome: Outcome, *, error_kind: str = KIND_OK, latency_ms: float = 0.0
    ) -> None:
        state = self._index[proxy]
        state.in_flight = max(0, state.in_flight - 1)
        state.last_check = time.time()
        if latency_ms:
            state.add_latency(latency_ms)
        if outcome is Outcome.OK:
            state.ok += 1
            state.fail_streak = 0
            state.cooldown_until = 0.0
        elif outcome is Outcome.BAN:
            state.ban += 1
            state.fail_streak += 1
            state.cooldown_until = time.monotonic() + self._ban_cooldown_s
        elif outcome is Outcome.FAIL and error_kind in PROXY_FAULT_KINDS:
            state.fail += 1
            state.fail_streak += 1
            if state.fail_streak >= self._max_fail_streak:
                state.cooldown_until = time.monotonic() + self._failure_cooldown_s


class DirectPool:
    """Напрямую, без прокси. Только локальные тесты и `trashcan run --direct`: в бою светит свой IP."""

    def __len__(self) -> int:
        return 0

    async def acquire(self) -> None:
        return None

    async def report(
        self, proxy: Proxy | None, outcome: Outcome, *, error_kind: str = KIND_OK, latency_ms: float = 0.0
    ) -> None:
        return None
