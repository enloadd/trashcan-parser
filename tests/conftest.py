"""Общие фикстуры: локальный сайт-муляж, сборка конвейера напрямую (без прокси), кассеты VCR."""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from aiohttp import web

from trashcan_parser.adapters.registry import Registry
from trashcan_parser.adapters.slap import SlapAdapter
from trashcan_parser.core.config import HttpConfig, PipelineConfig
from trashcan_parser.core.dedupe import BloomFilter
from trashcan_parser.core.pipeline import Pipeline
from trashcan_parser.core.resolver import Resolver
from trashcan_parser.core.transport import Transport
from trashcan_parser.marker.marker import Marker
from trashcan_parser.proxy.pool import DirectPool
from trashcan_parser.storage.memory import MemorySink
from trashcan_parser.vcr import Cassette

CDN = "https://cdn.example.test"
PAGE = f"""<html><head><meta property="og:image" content="{CDN}/pics/one.jpg">
<title>Gallery</title></head><body>
<img src="{CDN}/pics/two.png"> <img src="{CDN}/pics/two.png">
<video src="{CDN}/clip.mp4?token=1&amp;t=2"></video>
<a href="{CDN}/notes.jpg.php">not an image</a>
</body></html>"""


def make_app() -> web.Application:
    async def page(request: web.Request) -> web.Response:
        return web.Response(text=PAGE, content_type="text/html")

    async def gone(request: web.Request) -> web.Response:
        return web.Response(status=404, text="Not Found")

    async def empty(request: web.Request) -> web.Response:
        return web.Response(text="")

    async def forbidden(request: web.Request) -> web.Response:
        return web.Response(status=403, text="Forbidden")

    async def no_media(request: web.Request) -> web.Response:
        return web.Response(text="<html><body>" + "lorem ipsum dolor sit amet " * 10 + "</body></html>", content_type="text/html")

    async def picture(request: web.Request) -> web.Response:
        return web.Response(body=b"\x89PNG\r\n\x1a\n" + bytes(4096), content_type="image/png")

    async def big(request: web.Request) -> web.Response:
        return web.Response(text=f'<img src="{CDN}/first.jpg">' + "x" * 300_000 + f'<img src="{CDN}/last.jpg">', content_type="text/html")

    async def slow(request: web.Request) -> web.Response:
        await asyncio.sleep(1.0)
        return web.Response(text="late")

    async def go(request: web.Request) -> web.Response:
        raise web.HTTPFound("/page.html")

    async def to_picture(request: web.Request) -> web.Response:
        raise web.HTTPFound("/pic.png")

    async def loop(request: web.Request) -> web.Response:
        raise web.HTTPFound("/loop")

    app = web.Application()
    for path, handler in {
        "/go": go,
        "/page.html": page,
        "/gone": gone,
        "/empty": empty,
        "/forbidden": forbidden,
        "/nomedia": no_media,
        "/pic.png": picture,
        "/big": big,
        "/slow": slow,
        "/to-pic": to_picture,
        "/loop": loop,
    }.items():
        app.router.add_get(path, handler)
    return app


def http_config(**overrides) -> HttpConfig:
    return HttpConfig(**{"timeout_total_s": 3.0, "timeout_connect_s": 1.0, "timeout_read_s": 1.0, **overrides})


@pytest.fixture
async def site():
    runner = web.AppRunner(make_app())
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = runner.addresses[0][1]
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        await runner.cleanup()


@pytest.fixture
async def build():
    """Собирает конвейер с sink в память и закрывает транспорт после теста. По умолчанию — напрямую, без прокси."""
    transports: list[Transport] = []

    def make(
        *,
        pool=None,
        sink=None,
        registry: Registry | None = None,
        concurrency: int = 4,
        batch_size: int = 500,
        flush_interval: float = 0.05,
        http: HttpConfig | None = None,
        max_hops: int = 10,
        max_bytes: int = 2_000_000,
        config: PipelineConfig | None = None,
    ):
        transport = Transport(http or http_config())
        transports.append(transport)
        resolver = Resolver(
            transport, registry or Registry(SlapAdapter()), pool if pool is not None else DirectPool(),
            max_hops=max_hops, max_bytes=max_bytes,
        )
        sink = sink if sink is not None else MemorySink()
        if config is not None:  # путь CLI: конвейер, собранный из конфига
            pipeline = Pipeline.from_config(resolver, Marker(), sink, config)
        else:
            pipeline = Pipeline(
                resolver, Marker(), sink, concurrency=concurrency, batch_size=batch_size,
                flush_interval=flush_interval, bloom=BloomFilter(10_000),
            )
        return pipeline, sink

    yield make
    for transport in transports:
        await transport.close()


CASSETTES = Path(__file__).parent / "cassettes"


@pytest.fixture
def cassette():
    """Кассета VCR по имени файла: реальные ответы, воспроизведение без сети.

    Непроигранные ответы — провал теста: адаптер перестал делать записанные запросы, кассета протухла.
    """
    opened: list[tuple[str, Cassette]] = []

    def open_cassette(name: str) -> Cassette:
        tape = Cassette.load(CASSETTES / f"{name}.json")
        opened.append((name, tape))
        return tape

    yield open_cassette
    for name, tape in opened:
        assert not tape.unplayed(), f"кассета {name}: не проиграно {len(tape.unplayed())} ответов — адаптер их больше не запрашивает"
