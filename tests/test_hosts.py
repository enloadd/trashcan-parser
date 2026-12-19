"""Хосты: виды адресов против таблицы правил и реальные кассеты — каждая записана через пул прокси
(`trashcan check --record-cassette`)."""
from __future__ import annotations

import json
import re

from yarl import URL

from trashcan_parser.adapters import mega as M
from trashcan_parser.adapters.hosts import DROPBOX, GDRIVE, HOSTS, IMGBB, MEDIAFIRE, MEGA, PIXELDRAIN, PIXHOST, POSTIMAGES
from trashcan_parser.adapters.registry import Registry
from trashcan_parser.adapters.slap import SlapAdapter
from trashcan_parser.cli import build_registry
from trashcan_parser.core.models import KIND_SERVER, Status
from trashcan_parser.core.resolver import ResolveContext
from trashcan_parser.vcr import Cassette, VcrTransport


def make_ctx(cassette: Cassette) -> ResolveContext:
    return ResolveContext(VcrTransport(None, cassette), None, 5, 4_000_000, Registry(SlapAdapter()))


# ---- виды адресов -----------------------------------------------------------------------------


MEGA_FOLDER = "https://mega.nz/folder/lqNTSShJ#qWitNnxUyr-XwcxFRwAPPQ"
MEGA_FILE_KEY = "b7rUmWNmPSfh5J1xC6K8B0V0q_TQflyHpfE7NwNXqC0"

#: Виды адресов, которые поддерживаем. Id и ключи настоящие (из кассет) либо построены по формату хоста.
SHAPES = [
    (PIXELDRAIN, "https://pixeldrain.com/u/dt92pNgf"),
    (PIXELDRAIN, "https://pixeldrain.com/dt92pNgf"),
    (PIXELDRAIN, "https://pixeldrain.com/l/siraykwZ"),
    (POSTIMAGES, "https://postimg.cc/MXnr19Nb"),
    (POSTIMAGES, "https://postimg.cc/gallery/vYd6YX1"),
    (POSTIMAGES, "https://postimages.org/gallery/vYd6YX1"),
    (PIXHOST, "https://pixhost.to/show/6749/615240486_memory_specs.jpg"),
    (PIXHOST, "https://pixhost.to/gallery/AbCdEf12"),
    (MEDIAFIRE, "https://www.mediafire.com/file/k3my6y94iyjobeq/Bonjour-Trial-iPhone.zip/file"),
    (MEDIAFIRE, "https://www.mediafire.com/file/k3my6y94iyjobeq/file"),
    (MEDIAFIRE, "https://www.mediafire.com/?k3my6y94iyjobeq"),
    (IMGBB, "https://ibb.co/AbCdEf12"),
    (IMGBB, "https://ibb.co/album/AbCdEf12"),
    (IMGBB, "https://imgbb.com/album/AbCdEf12"),
    (DROPBOX, "https://www.dropbox.com/scl/fi/pw84ij6qz3uqz2j8w4h8/Photo.jpg?rlkey=rLk123&st=st456&dl=0"),
    (DROPBOX, "https://www.dropbox.com/s/1a2b3c4d5e6f/clip.mp4?dl=0"),
    (GDRIVE, "https://drive.google.com/file/d/1AHn99gSXRWjPHixmni1Z5fAQ9Jf3xjrt/view?usp=sharing"),
    (GDRIVE, "https://drive.google.com/drive/folders/1FYLaoscxWBV_BU5sFouf7XCrv7cKktBY"),
    (GDRIVE, "https://drive.google.com/folders/1FYLaoscxWBV_BU5sFouf7XCrv7cKktBY"),
    (MEGA, MEGA_FOLDER),
    (MEGA, f"https://mega.io/folder/lqNTSShJ#qWitNnxUyr-XwcxFRwAPPQ/file/QzlRkbDT"),
    (MEGA, f"https://mega.nz/file/QzlRkbDT#{MEGA_FILE_KEY}"),
    (MEGA, "https://mega.co.nz/#F!lqNTSShJ!qWitNnxUyr-XwcxFRwAPPQ"),
    (MEGA, f"https://mega.co.nz/#!QzlRkbDT!{MEGA_FILE_KEY}"),
    (MEGA, "https://mega.co.nz/#F!lqNTSShJ!qWitNnxUyr-XwcxFRwAPPQ!QzlRkbDT"),
]


def test_address_shapes_reach_a_rule_of_their_host():
    """Каждый поддерживаемый вид адреса совпадает хоть с одним правилом своего адаптера — и через боевой реестр
    попадает в него. Ошибки, которые здесь ловятся: паттерн MEGA без групп, Dropbox мимо обоих своих видов
    адресов, Mediafire мимо /file/{id}/{имя}/file — все они молча уходили в общий разбор страницы."""
    registry = build_registry()

    for adapter, url in SHAPES:
        assert registry.for_url(url) is adapter, url
        assert any(rule.match.search(url) for rule in adapter.rules), url


def test_every_declared_host_has_a_sample():
    """Хост объявлен адаптеру — значит, вид адреса с ним (или с его поддоменом) в таблице есть; иначе адреса
    этого хоста не проверены."""
    sampled = {URL(url).host for _, url in SHAPES}

    for adapter in HOSTS:
        for host in adapter.hosts:
            assert any(sample == host or sample.endswith("." + host) for sample in sampled), (
                f"{host}: объявлен адаптеру, но вида адреса с ним в таблице нет"
            )


# ---- postimages -------------------------------------------------------------------------------


async def test_postimages_single_page_gives_the_full_image(cassette):
    ctx = make_ctx(cassette("postimages_page"))

    result = await POSTIMAGES.resolve(ctx, "https://postimg.cc/MXnr19Nb")

    assert result.status is Status.OK and [link.url for link in result.media] == ["https://i.postimg.cc/nV2bb515/image.jpg"]


async def test_postimages_gallery_lists_all_images(cassette):
    ctx = make_ctx(cassette("postimages_gallery"))

    result = await POSTIMAGES.resolve(ctx, "https://postimg.cc/gallery/vYd6YX1")

    assert result.status is Status.OK and [link.url for link in result.media] == [
        "https://i.postimg.cc/vc3pHkxj/1.png",
        "https://i.postimg.cc/F7D2s8kG/2.png",
    ]


# ---- pixhost ----------------------------------------------------------------------------------


async def test_pixhost_takes_the_original_not_the_thumbnail(cassette):
    """og:image у pixhost — миниатюра, общий разбор отдал бы её; правило берёт img#image."""
    ctx = make_ctx(cassette("pixhost_show"))

    result = await PIXHOST.resolve(ctx, "https://pixhost.to/show/6749/615240486_memory_specs.jpg")

    assert result.status is Status.OK and [link.url for link in result.media] == [
        "https://img1.pixhost.to/images/6749/615240486_memory_specs.jpg",
    ]
    assert len(ctx.hops) == 1


# ---- mediafire --------------------------------------------------------------------------------


async def test_mediafire_archive_is_no_media_not_a_media_link(cassette):
    """Правило видит кнопку скачивания, но архив — не фото/видео: no_media, а не иконка zip из og:image."""
    tape = cassette("mediafire_file")
    url = "https://www.mediafire.com/file/k3my6y94iyjobeq/Bonjour-Trial-iPhone.zip/file"

    result = await MEDIAFIRE.resolve(make_ctx(tape), url)

    assert (result.status, result.media) == (Status.NO_MEDIA, [])
    assert re.search(r'<a[^>]*href="https://download[^"]*\.zip"[^>]*id="downloadButton"', tape.interactions[0]["response"]["body"])  # правило ссылку видело


# ---- Google Drive -----------------------------------------------------------------------------


async def test_gdrive_folder_without_media_is_no_media(cassette):
    """Реальная папка из PDF: listing разобран, по файлам не ходили, медиа нет."""
    ctx = make_ctx(cassette("gdrive_folder"))

    result = await GDRIVE.resolve(ctx, "https://drive.google.com/drive/folders/1FYLaoscxWBV_BU5sFouf7XCrv7cKktBY")

    assert (result.status, result.media, len(ctx.hops)) == (Status.NO_MEDIA, [], 1)


async def test_gdrive_big_archive_goes_through_confirmation_and_is_no_media(cassette):
    """Крупный файл: 303 → страница «Virus scan warning» с формой; архив — не медиа."""
    ctx = make_ctx(cassette("gdrive_file_big"))

    result = await GDRIVE.resolve(ctx, "https://drive.google.com/file/d/1AHn99gSXRWjPHixmni1Z5fAQ9Jf3xjrt/view")

    assert (result.status, result.media) == (Status.NO_MEDIA, [])
    assert [(hop.method, hop.status) for hop in ctx.hops] == [("GET", 303), ("GET", 200)]


# ---- MEGA -------------------------------------------------------------------------------------

FIRST_FILE = ("https://mega.nz/folder/lqNTSShJ#qWitNnxUyr-XwcxFRwAPPQ/file/QzlRkbDT", "20260516_165731_755.jpg")


async def test_mega_folder_lists_files_with_decrypted_names(cassette):
    """Реальная папка (обложки альбома): один запрос листинга, имена расшифрованы ключом из ссылки."""
    ctx = make_ctx(cassette("mega_folder"))

    result = await MEGA.resolve(ctx, MEGA_FOLDER)

    assert result.status is Status.OK and len(result.media) == 153
    assert all(re.fullmatch(r"https://mega\.nz/folder/lqNTSShJ#qWitNnxUyr-XwcxFRwAPPQ/file/[A-Za-z0-9_-]{8}", link.url) for link in result.media)
    assert all(link.file_name and link.file_name.lower().endswith(".jpg") for link in result.media)
    assert [(hop.method, hop.status) for hop in ctx.hops] == [("POST", 200)]


async def test_mega_file_inside_folder_is_one_link_from_the_same_listing(cassette):
    ctx = make_ctx(cassette("mega_folder"))

    result = await MEGA.resolve(ctx, "https://mega.nz/folder/lqNTSShJ#qWitNnxUyr-XwcxFRwAPPQ/file/QzlRkbDT")

    assert [(link.url, link.file_name) for link in result.media] == [FIRST_FILE]
    assert len(ctx.hops) == 1


async def test_mega_legacy_links_resolve_like_modern_ones(cassette):
    """Ссылка до 2020 года (#F!папка!ключ) — та же папка: тот же запрос листинга, тот же итог."""
    url = "https://mega.co.nz/#F!lqNTSShJ!qWitNnxUyr-XwcxFRwAPPQ"

    result = await MEGA.resolve(make_ctx(cassette("mega_folder")), url)

    assert result.status is Status.OK and len(result.media) == 153 and result.url == url


async def test_mega_file_from_a_folder_is_dead_by_its_own_handle(cassette):
    """Реальный ответ API: файл из папки по своему handle не открывается (-9). Поэтому ссылки файлов папки —
    через /folder/…/file/…, а не /file/{handle}#{ключ}."""
    ctx = make_ctx(cassette("mega_file"))

    result = await MEGA.resolve(ctx, f"https://mega.nz/file/QzlRkbDT#{MEGA_FILE_KEY}")

    assert (result.status, result.error, result.media) == (Status.DEAD, "api -9", [])


async def test_mega_standalone_file_that_is_gone_is_error_not_no_media(cassette):
    """Реальная ссылка-файл из README meganz/android: API отвечает -2 (файла больше нет). Это error —
    кандидат на ретрай другим прокси, а не «медиа нет»."""
    ctx = make_ctx(cassette("mega_file_standalone"))

    result = await MEGA.resolve(ctx, "https://mega.nz/file/N2k2XRaA#bS9iudrjiULmMaGbBKErsYosELbnU22b8Zj213Ti1nE")

    assert (result.status, result.error, result.error_kind, result.media) == (Status.ERROR, "api -2", KIND_SERVER, [])


async def test_mega_standalone_file_decrypts_the_name_from_attrs(cassette):
    """Отдельный файл. Ответ API на «g» собран здесь (живая ссылка-файл из README MEGA оказалась мертва,
    см. тест выше), но атрибуты и ключ настоящие — из листинга папки: расшифровка та же, что в бою."""
    listing = cassette("mega_folder")
    request = listing.interactions[0]["request"]
    nodes = json.loads(listing.replay(request["method"], request["url"], request["body"]).text)[0]["f"]
    attrs = next(node["a"] for node in nodes if node["h"] == "QzlRkbDT")
    api = M.API.format(handle="QzlRkbDT")
    body = json.dumps([{"a": "g", "g": 1, "n": "QzlRkbDT", "p": MEGA_FILE_KEY}])
    tape = Cassette([{
        "request": {"method": "POST", "url": api, "body": body},
        "response": {"status": 200, "content_type": "application/json", "location": None, "truncated": False,
                     "body": json.dumps({"s": 5000, "at": attrs, "g": "https://dl.test/x"})},
    }])
    url = f"https://mega.nz/file/QzlRkbDT#{MEGA_FILE_KEY}"

    result = await MEGA.resolve(make_ctx(tape), url)

    (link,) = result.media
    assert result.status is Status.OK and (link.url, link.file_name) == (url, FIRST_FILE[1])
    assert not tape.unplayed()
