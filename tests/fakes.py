"""Подделки и помощники для тестов: транспорт по сценарию и управляемые часы.

Политика пула и health-checker проверяются без сети и без sleep: время двигаем руками,
ответы прокси выдаём по сценарию.
"""
from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable

from trashcan_parser.core.models import Response
from trashcan_parser.proxy.models import Proxy
from trashcan_parser.proxy.pool import Pool

Handler = Callable[[Proxy | None, str], Response | Awaitable[Response]]

ECHO_URLS = ("https://echo.test/ip", "https://echo2.test/ip", "http://echo.test/ip")


class Clock:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_proxy(n: int, kind: str = "http") -> Proxy:
    return Proxy(fp=f"p{n}", ip=f"10.0.0.{n}", port=1080, type=kind)


def make_pool(*proxies: Proxy, clock: Clock | None = None, **overrides) -> Pool:
    """Пул с коротким ожиданием: тестам негоже ждать 30 с, когда горячего прокси нет."""
    options: dict = {"acquire_timeout_s": 0.02}
    options.update(overrides)
    return Pool(proxies, clock=clock or Clock(), **options)


def state_of(pool: Pool, n: int):
    return next(state for state in pool.snapshot() if state.proxy.fp == f"p{n}")


def hot_pool(*numbers: int, clock: Clock | None = None, **overrides) -> Pool:
    """Пул, где перечисленные прокси уже горячие; латентность растёт с номером — порядок выдачи предсказуем."""
    pool = make_pool(*(make_proxy(n) for n in numbers), clock=clock, **overrides)
    for state in pool.snapshot():
        n = int(state.proxy.fp[1:])
        pool.probe_ok(state, 100.0 * n, True)
    return pool


def echo(url: str, latency_ms: float = 150.0) -> Response:
    """Успешный ответ echo-эндпоинта: то, что ждёт проба health-checker."""
    return Response(
        url=url, status=200, content_type="application/json", body=b'{"ip":"203.0.113.7"}', total_ms=latency_ms
    )


def page(url: str, text: str = "<html><body>" + "lorem ipsum dolor sit amet " * 20 + "</body></html>", status: int = 200) -> Response:
    return Response(url=url, status=status, content_type="text/html; charset=utf-8", body=text.encode(), total_ms=20.0)


def media_page(url: str, name: str = "a.jpg") -> Response:
    return page(url, f'<html><body><img src="https://cdn.test/{name}"> {"text " * 20}</body></html>')


def failure(url: str, kind: str = "timeout") -> Response:
    return Response(url=url, error=f"{kind} error", error_kind=kind, total_ms=8000.0)


def by_proxy(table: dict[str, Callable[[str], Response]], default: Callable[[str], Response] = failure) -> Handler:
    """Обработчик «прокси → сценарий ответов»; неизвестные прокси получают default."""

    def handler(proxy: Proxy | None, url: str) -> Response:
        if proxy is None:
            return default(url)
        return table.get(proxy.fp, default)(url)

    return handler


def always(response: Callable[[str], Response]) -> Handler:
    """Один и тот же ответ любому прокси на любой URL (адаптер (url) → (proxy, url))."""

    def handler(proxy: Proxy | None, url: str) -> Response:
        return response(url)

    return handler


class FakeTransport:
    """Транспорт по сценарию: handler(proxy, url) → Response (можно coroutine). Помнит запросы и закрытые сессии."""

    def __init__(self, handler: Handler) -> None:
        self._handler = handler
        self.calls: list[tuple[str, str]] = []  # (прокси, url) — по каждому запросу
        self.requests: list[tuple[str, str, str | None, object]] = []  # (прокси, method, url, тело) — с методом и формой
        self.dropped: list[str] = []

    async def fetch(
        self,
        proxy: Proxy | None,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout_s: float | None = None,
        method: str = "GET",
        data=None,
        headers: dict[str, str] | None = None,
    ) -> Response:
        who = proxy.fp if proxy is not None else "direct"
        self.calls.append((who, url))
        self.requests.append((who, method, url, data))
        result = self._handler(proxy, url)
        if inspect.isawaitable(result):
            result = await result
        return result

    async def drop(self, proxy: Proxy) -> None:
        self.dropped.append(proxy.fp)

    async def close(self) -> None:
        return None
