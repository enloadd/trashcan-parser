"""Транспорт: реальный локальный сервер, классификация сбоев, лимит тела."""
from __future__ import annotations

import asyncio
import errno
import socket
import ssl
from types import SimpleNamespace

import aiohttp
import aiohttp_socks
import python_socks
import pytest
from conftest import http_config

from trashcan_parser.core.transport import Transport, classify_error


def closed_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


async def test_redirect_is_not_followed_by_transport(site):
    """Цепочку ведёт движок (лог хопов), транспорт отдаёт только первый ответ."""
    transport = Transport(http_config())
    try:
        resp = await transport.fetch(None, f"{site}/go")
    finally:
        await transport.close()
    assert (resp.ok, resp.status, resp.location, resp.body) == (True, 302, "/page.html", b"")


async def test_media_body_is_not_read(site):
    transport = Transport(http_config())
    try:
        resp = await transport.fetch(None, f"{site}/pic.png")
    finally:
        await transport.close()
    assert (resp.ok, resp.is_media, resp.body, resp.mime) == (True, True, b"", "image/png")


async def test_body_is_capped_at_max_bytes(site):
    transport = Transport(http_config())
    try:
        resp = await transport.fetch(None, f"{site}/big", max_bytes=10_000)
    finally:
        await transport.close()
    assert resp.truncated and len(resp.body) >= 10_000 < 300_000


async def test_html_is_decoded(site):
    transport = Transport(http_config())
    try:
        resp = await transport.fetch(None, f"{site}/page.html")
    finally:
        await transport.close()
    assert "og:image" in resp.text and resp.mime == "text/html"


async def test_unreachable_endpoint_is_connect_error():
    # Windows отвечает «refused» на закрытый порт не сразу, а после пары ретраев (~2 с) — таймаут connect ставим с запасом.
    transport = Transport(http_config(timeout_connect_s=5.0, timeout_total_s=8.0))
    try:
        resp = await transport.fetch(None, f"http://127.0.0.1:{closed_port()}/")
    finally:
        await transport.close()
    assert not resp.ok and resp.error_kind == "connect"


async def test_slow_endpoint_is_timeout(site):
    transport = Transport(http_config(timeout_total_s=0.3))
    try:
        resp = await transport.fetch(None, f"{site}/slow")
    finally:
        await transport.close()
    assert not resp.ok and resp.error_kind == "timeout"


async def test_malformed_url_is_local_error():
    transport = Transport(http_config())
    try:
        resp = await transport.fetch(None, "http://[::1")
    finally:
        await transport.close()
    assert not resp.ok and resp.error_kind == "local"


def _conn_key():
    return SimpleNamespace(host="proxy.test", port=1080, ssl=None, proxy=None, proxy_auth=None, proxy_headers_hash=None)


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (asyncio.TimeoutError(), "timeout"),
        (aiohttp.ServerTimeoutError(None, "slow"), "timeout"),
        (aiohttp_socks.ProxyTimeoutError("Proxy connection timed out: 8.0"), "timeout"),  # случай из живого прогона
        (python_socks.ProxyTimeoutError("raw"), "timeout"),
        (aiohttp.InvalidURL("http://[::1"), "local"),
        (OSError(errno.EMFILE, "too many open files"), "local"),
        (aiohttp.ClientConnectorCertificateError(_conn_key(), ssl.CertificateError("bad")), "tls"),
        (aiohttp.ClientProxyConnectionError(_conn_key(), OSError(111, "refused")), "proxy"),
        (aiohttp.ClientHttpProxyError(None, (), status=502, message="Bad Gateway"), "proxy"),  # случай из живого прогона
        (aiohttp_socks.ProxyConnectionError("closed"), "proxy"),
        (aiohttp_socks.ProxyError("Host unreachable", 5), "proxy"),
        (python_socks.ProxyConnectionError("raw"), "proxy"),
        (python_socks.ProxyError("raw"), "proxy"),
        (aiohttp.ClientConnectorError(_conn_key(), OSError(111, "refused")), "connect"),
        (aiohttp.ServerDisconnectedError(), "connect"),
        (OSError(errno.ECONNRESET, "reset"), "error"),  # чужой OSError без вины прокси и не локальный ресурс
        (RuntimeError("bug"), "error"),
    ],
)
def test_error_classification(exc, expected):
    assert classify_error(exc) == expected
