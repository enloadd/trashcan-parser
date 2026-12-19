"""Транспорт: aiohttp, одна ClientSession на прокси.

aiohttp-socks привязывает коннектор к одному прокси, поэтому сессия на прокси; заодно это даёт
изоляцию cookie между прокси, keep-alive на каждый прокси и закрытие сессии при бане.
Схемы и режим DNS — как в harvester (proxy.models): тип https говорит обычным HTTP CONNECT.
"""
from __future__ import annotations

import asyncio
import errno
import logging
import time
from collections import OrderedDict
from typing import Any

import aiohttp
import python_socks
from aiohttp import ClientResponse, ClientSession, TCPConnector
# У aiohttp-socks свои классы ошибок рукопожатия (plain Exception, не наследники aiohttp.ClientError);
# у python_socks — другие с теми же именами. Ловим обе семьи.
from aiohttp_socks import ProxyConnectionError, ProxyConnector, ProxyError, ProxyTimeoutError

from ..proxy.models import Proxy
from .config import HttpConfig
from .models import (
    KIND_CONNECT,
    KIND_ERROR,
    KIND_LOCAL,
    KIND_PROXY,
    KIND_TIMEOUT,
    KIND_TLS,
    Response,
)

logger = logging.getLogger("trashcan.transport")

CHUNK_SIZE = 64 * 1024
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
#: errno локальных сбоев: «нам не хватило ресурсов», а не «прокси плохой».
LOCAL_ERRNOS = frozenset(getattr(errno, name) for name in ("EMFILE", "ENFILE", "ENOBUFS", "ENOMEM"))
ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"


def classify_error(exc: BaseException) -> str:
    """Класс сбоя → приговор прокси в пуле: timeout/proxy/connect — вина прокси, local — наша.

    Ветки — от специфичных классов к общим: сертификатная ошибка aiohttp наследует и ValueError,
    поэтому проверка на ValueError (кривой URL) должна идти после TLS.
    """
    if isinstance(exc, TimeoutError):  # asyncio.timeout, ServerTimeoutError, python_socks.ProxyTimeoutError
        return KIND_TIMEOUT
    if isinstance(exc, ProxyTimeoutError):  # обёртка aiohttp-socks — не наследник TimeoutError
        return KIND_TIMEOUT
    if isinstance(exc, (aiohttp.ClientConnectorCertificateError, aiohttp.ClientConnectorSSLError, aiohttp.ClientSSLError)):
        return KIND_TLS
    if isinstance(
        exc,
        (
            aiohttp.ClientProxyConnectionError,
            aiohttp.ClientHttpProxyError,  # прокси ответил на CONNECT ошибкой (502/503...) — сбой на его стороне
            ProxyConnectionError,
            ProxyError,
            python_socks.ProxyConnectionError,
            python_socks.ProxyError,
        ),
    ):
        return KIND_PROXY
    if isinstance(exc, aiohttp.ClientConnectionError):
        return KIND_CONNECT
    if isinstance(exc, ValueError):  # InvalidURL и прочие кривые URL/заголовки
        return KIND_LOCAL
    if isinstance(exc, OSError) and exc.errno in LOCAL_ERRNOS:
        return KIND_LOCAL
    return KIND_ERROR


class Transport:
    def __init__(self, cfg: HttpConfig, *, max_sessions: int = 512) -> None:
        self._cfg = cfg
        self._headers = {
            "User-Agent": cfg.user_agent,
            "Accept": ACCEPT,
            "Accept-Language": "en-US,en;q=0.9",
        }
        self._timeout = aiohttp.ClientTimeout(total=None, sock_connect=cfg.timeout_connect_s, sock_read=cfg.timeout_read_s)
        self._ssl: Any = cfg.verify_ssl  # aiohttp: ssl=False — не проверять сертификат
        self._max_sessions = max_sessions
        self._sessions: OrderedDict[str, tuple[ClientSession, str | None]] = OrderedDict()

    async def fetch(
        self,
        proxy: Proxy | None,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout_s: float | None = None,
        method: str = "GET",
        data: dict[str, str] | str | bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> Response:
        """Один запрос без следования редиректам (цепочку ведёт движок). Сбой не бросает исключение, а возвращается в Response.

        timeout_s — более короткий бюджет на хоп (для проб health-checker); по умолчанию бюджет из конфига.
        method/data — шаги многостраничных потоков хостов (отправка формы шортнера); dict кодируется как form-urlencoded.
        """
        session, proxy_arg = await self._session(proxy)
        cfg = self._cfg
        started = time.perf_counter()
        timeout = self._timeout
        if timeout_s is not None:
            timeout = aiohttp.ClientTimeout(
                total=None, sock_connect=min(cfg.timeout_connect_s, timeout_s), sock_read=timeout_s
            )
        try:
            async with asyncio.timeout(cfg.timeout_total_s if timeout_s is None else timeout_s):
                async with session.request(
                    method, url, proxy=proxy_arg, allow_redirects=False, timeout=timeout, data=data, headers=headers
                ) as resp:
                    ttfb_ms = (time.perf_counter() - started) * 1000
                    out = await self._read(resp, cfg.max_body_bytes if max_bytes is None else max_bytes)
                    out.ttfb_ms = ttfb_ms
                    out.total_ms = (time.perf_counter() - started) * 1000
                    return out
        except Exception as exc:
            kind = classify_error(exc)
            logger.debug("сбой fetch %s [%s] %s: %r", url, kind, "direct" if proxy is None else proxy.endpoint, exc)
            return Response(
                url=url,
                error=f"{type(exc).__name__}: {exc}"[:300],
                error_kind=kind,
                total_ms=(time.perf_counter() - started) * 1000,
            )

    @staticmethod
    async def _read(resp: ClientResponse, max_bytes: int) -> Response:
        status = resp.status
        content_type = resp.headers.get("Content-Type", "").lower()
        is_media = content_type.startswith(("image/", "video/"))
        length = resp.headers.get("Content-Length")
        out = Response(
            url=str(resp.url), status=status, content_type=content_type, location=resp.headers.get("Location"), is_media=is_media,
            disposition=resp.headers.get("Content-Disposition"), length=int(length) if length and length.isdigit() else None,
        )
        if is_media or status in REDIRECT_STATUSES:
            resp.close()  # тело не нужно — соединение не держим
            return out
        buf = bytearray()
        async for chunk in resp.content.iter_chunked(CHUNK_SIZE):
            buf += chunk
            if len(buf) >= max_bytes:
                out.truncated = True
                resp.close()
                break
        out.body = bytes(buf)
        return out

    async def drop(self, proxy: Proxy) -> None:
        """Закрыть сессию прокси (бан): его соединения и cookie больше не используются."""
        entry = self._sessions.pop(proxy.url, None)
        if entry is not None:
            await entry[0].close()

    async def close(self) -> None:
        sessions, self._sessions = list(self._sessions.values()), OrderedDict()
        for session, _ in sessions:
            await session.close()

    async def _session(self, proxy: Proxy | None) -> tuple[ClientSession, str | None]:
        key = proxy.url if proxy is not None else ""
        entry = self._sessions.get(key)
        if entry is None:
            entry = self._create(proxy)
            self._sessions[key] = entry
            while len(self._sessions) > self._max_sessions:
                _, (stale, _) = self._sessions.popitem(last=False)
                await stale.close()
        self._sessions.move_to_end(key)
        return entry

    def _create(self, proxy: Proxy | None) -> tuple[ClientSession, str | None]:
        common: dict[str, Any] = {"limit": self._cfg.per_proxy_connections, "ssl": self._ssl, "ttl_dns_cache": 300}
        if proxy is not None and proxy.scheme.startswith("socks"):
            connector = ProxyConnector.from_url(proxy.url, rdns=proxy.remote_dns, limit=common["limit"], ssl=common["ssl"])
            proxy_arg = None  # прокси зашит в коннектор
        else:
            connector = TCPConnector(**common)
            proxy_arg = proxy.url if proxy is not None else None  # http-прокси передаётся в запрос
        return ClientSession(connector=connector, headers=self._headers), proxy_arg
