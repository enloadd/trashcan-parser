"""Адаптер pixeldrain — на реальных кассетах (записаны через пул прокси). Ни одного запроса в сеть."""
from __future__ import annotations

import json

from fakes import FakeTransport, hot_pool, page

from trashcan_parser.adapters.pixeldrain import PixeldrainAdapter
from trashcan_parser.adapters.registry import Registry
from trashcan_parser.adapters.slap import SlapAdapter
from trashcan_parser.core.dedupe import BloomFilter
from trashcan_parser.core.models import Response, Status
from trashcan_parser.core.pipeline import Pipeline
from trashcan_parser.core.resolver import ResolveContext, Resolver
from trashcan_parser.marker.marker import Marker
from trashcan_parser.storage.memory import MemorySink
from trashcan_parser.vcr import Cassette, VcrTransport

API = "https://pixeldrain.com/api"


def make_ctx(cassette) -> ResolveContext:
    return ResolveContext(VcrTransport(None, cassette), None, 5, 100_000, Registry(SlapAdapter()))


async def test_image_file_gives_direct_link_with_type_and_name(cassette):
    ctx = make_ctx(cassette("pixeldrain_file_image"))

    result = await PixeldrainAdapter().resolve(ctx, "https://pixeldrain.com/u/dt92pNgf")

    assert result.status is Status.OK and result.final_url == "https://pixeldrain.com/u/dt92pNgf"
    assert [(link.url, link.content_type, link.file_name) for link in result.media] == [
        (f"{API}/file/dt92pNgf", "image/png", "image.png"),
    ]
    assert [hop.url for hop in ctx.hops] == [f"{API}/file/dt92pNgf/info"]  # один JSON-запрос, файл не качали


async def test_bare_file_link_is_the_same_file(cassette):
    ctx = make_ctx(cassette("pixeldrain_file_image"))

    result = await PixeldrainAdapter().resolve(ctx, "https://pixeldrain.com/dt92pNgf")

    assert result.status is Status.OK and result.media[0].file_name == "image.png"


async def test_non_media_file_is_no_media(cassette):
    """Аудио и архивы не тянем: приоритет проекта — фото/видео."""
    ctx = make_ctx(cassette("pixeldrain_file_not_media"))

    result = await PixeldrainAdapter().resolve(ctx, "https://pixeldrain.com/u/r3bqXm93")

    assert (result.status, result.media) == (Status.NO_MEDIA, [])


async def test_missing_file_is_dead(cassette):
    ctx = make_ctx(cassette("pixeldrain_file_missing"))

    result = await PixeldrainAdapter().resolve(ctx, "https://pixeldrain.com/u/RPRps44z")

    assert (result.status, result.error) == (Status.DEAD, "not_found")


async def test_list_without_media_files_is_no_media(cassette):
    """Реальный список (сингл группы): mp3 и rar — медиа нет, и за ним мы не ходим."""
    ctx = make_ctx(cassette("pixeldrain_list_audio"))

    result = await PixeldrainAdapter().resolve(ctx, "https://pixeldrain.com/l/siraykwZ")

    assert result.status is Status.NO_MEDIA
    assert [hop.url for hop in ctx.hops] == [f"{API}/list/siraykwZ"]  # один запрос на весь список, не по файлу


async def test_missing_list_is_dead(cassette):
    ctx = make_ctx(cassette("pixeldrain_list_missing"))

    result = await PixeldrainAdapter().resolve(ctx, "https://pixeldrain.com/l/Ad8AzxtV")

    assert (result.status, result.error) == (Status.DEAD, "not_found")


def tape_with(url: str, payload: dict, status: int = 200) -> VcrTransport:
    """Синтетическая кассета: структура ответа — из документации API pixeldrain, значения выдуманы."""
    interaction = {
        "request": {"method": "GET", "url": url, "body": None},
        "response": {
            "status": status, "content_type": "application/json", "location": None, "truncated": False, "body": json.dumps(payload)
        },
    }
    return VcrTransport(None, Cassette([interaction]))


async def test_list_keeps_only_image_and_video_files_in_order():
    """Синтетика (реального списка с картинками не нашлось): фильтр по типу файла внутри списка."""
    files = [
        {"id": "cover01", "name": "cover.jpg", "mime_type": "image/jpeg"},
        {"id": "song001", "name": "01.mp3", "mime_type": "audio/mpeg"},
        {"id": "clip001", "name": "clip.mp4", "mime_type": "video/mp4"},
        {"id": "pack001", "name": "photos.zip", "mime_type": "application/zip"},
    ]
    ctx = ResolveContext(tape_with(f"{API}/list/Alb0m123", {"success": True, "id": "Alb0m123", "title": "x", "files": files}), None, 5, 1000, Registry(SlapAdapter()))

    result = await PixeldrainAdapter().resolve(ctx, "https://pixeldrain.com/l/Alb0m123")

    assert result.status is Status.OK and [(link.url, link.file_name) for link in result.media] == [
        (f"{API}/file/cover01", "cover.jpg"),
        (f"{API}/file/clip001", "clip.mp4"),
    ]


async def test_download_captcha_is_banned():
    """Хост требует капчу за скачивание: её не обходим — это бан, с ним работает ротация прокси."""
    ctx = ResolveContext(
        tape_with(f"{API}/file/Cap0file/info", {"success": False, "value": "file_rate_limited_captcha_required", "message": "x"}, status=403),
        None, 5, 1000, Registry(SlapAdapter()),
    )

    result = await PixeldrainAdapter().resolve(ctx, "https://pixeldrain.com/u/Cap0file")

    assert (result.status, result.error) == (Status.BANNED, "file_rate_limited_captcha_required")


async def test_200_without_json_is_server_error_not_no_media():
    """Щит или сломанный API отвечает 200 страницей — это не «медиа нет»."""
    html = Response(url=f"{API}/file/abc12345/info", status=200, content_type="text/html", body=b"<html>Just a moment</html>")
    ctx = ResolveContext(FakeTransport(lambda proxy, url: html), None, 5, 1000, Registry(SlapAdapter()))

    result = await PixeldrainAdapter().resolve(ctx, "https://pixeldrain.com/u/abc12345")

    assert result.status is Status.ERROR and result.error_kind == "server"


async def test_other_site_pages_go_through_common_page_parsing():
    ctx = ResolveContext(FakeTransport(lambda proxy, url: page(url, '<meta property="og:image" content="https://cdn.test/x.jpg">')), None, 5, 1000, Registry(SlapAdapter()))

    result = await PixeldrainAdapter().resolve(ctx, "https://pixeldrain.com/api")

    assert result.status is Status.OK and result.media[0].url == "https://cdn.test/x.jpg"


async def test_record_carries_type_and_real_file_name(cassette):
    """Сквозной путь: реестр → адаптер → маркировка → запись. Ссылка без расширения, а тип и имя на месте."""
    registry = Registry(SlapAdapter())
    registry.add(PixeldrainAdapter(), "pixeldrain.com")
    resolver = Resolver(VcrTransport(None, cassette("pixeldrain_file_image")), registry, hot_pool(1))
    sink = MemorySink()
    pipeline = Pipeline(resolver, Marker(), sink, concurrency=1, batch_size=10, flush_interval=0.05, bloom=BloomFilter(100))

    stats = await pipeline.run(["https://pixeldrain.com/u/dt92pNgf"])

    (record,) = sink.records
    assert stats.media == 1 and record.result.status is Status.OK
    assert (record.items[0].media_type, record.items[0].file_name, record.items[0].tags) == ("photo", "image.png", ["photo"])
