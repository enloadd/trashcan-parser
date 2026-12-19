"""Таблица правил хостов. Новый хост — запись здесь, а не новый файл с кодом.

Внутри хоста правила идут от дешёвых к дорогим, стоп на первом попадании. `verify` — чем подтверждено
вживую (дата проверки через пул прокси); пустая строка — правило написано по известной разметке
хоста, живого образца не нашлось (в README такие помечены).
"""
from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING
from urllib.parse import urlencode

from yarl import URL

from ..core.html import first_form
from ..core.media import OTHER, media_type, name_from_disposition
from ..core.models import MediaLink, ResolveResult, Status
from ..core.verdict import page_verdict
from .driver import Css, Custom, Json, RuleAdapter, _ok, probe_direct
from .mega import FILE_LINK, FOLDER_LINK, LEGACY_LINK, legacy_mega, mega_file, mega_folder

if TYPE_CHECKING:
    from ..core.resolver import ResolveContext

# ---- pixeldrain -------------------------------------------------------------------------------
# Файл и список по ID через открытый API: один JSON-запрос, тело файла не трогаем.
PIXELDRAIN = RuleAdapter(
    ("pixeldrain.com",),
    (
        Json(
            match=re.compile(r"pixeldrain\.com/(?:u/)?(?P<id>[A-Za-z0-9_]{4,32})/?(?:\?.*)?$"),
            endpoint="https://pixeldrain.com/api/file/{id}/info",
            url="https://pixeldrain.com/api/file/{id}",
        ),
        Json(
            match=re.compile(r"pixeldrain\.com/l/(?P<id>[A-Za-z0-9_]{4,32})/?(?:\?.*)?$"),
            endpoint="https://pixeldrain.com/api/list/{id}",
            items="files",
            url="https://pixeldrain.com/api/file/{id}",
        ),
    ),
    verify="2026-12-20: файл-изображение, аудио, удалённый файл, список — на кассетах и вживую",
)

# ---- postimages -------------------------------------------------------------------------------
# Страница картинки и галерея: <img src="https://i.postimg.cc/…"> — это полные изображения.
POSTIMAGES = RuleAdapter(
    ("postimg.cc", "postimages.org"),
    (Css(match=re.compile(r"(?:postimg\.cc|postimages\.org)/(?:gallery/)?[A-Za-z0-9]{6,12}(?:/[^/?#]+)?/?(?:\?.*)?$"), selector='img[src*="i.postimg.cc/"]'),),
    verify="2026-12-20: страница картинки и галерея",
)

# ---- pixhost ----------------------------------------------------------------------------------
# og:image у pixhost — миниатюра, поэтому общий разбор не годится: оригинал лежит в img#image.
# В галерее адреса миниатюр t3.pixhost.to/thumbs/N/M_name.jpg переписываются в оригиналы: номер шарда
# в поддомене у тех и других одинаковый (проверено: чужой шард отвечает removed.png).
PIXHOST = RuleAdapter(
    ("pixhost.to",),
    (
        Css(match=re.compile(r"pixhost\.to/show/\d+/"), selector="img#image"),
        Css(
            match=re.compile(r"pixhost\.to/gallery/[A-Za-z0-9]+"),
            selector='img[src*="pixhost.to/thumbs/"]',
            replace=(re.compile(r"//t(\d)\.pixhost\.to/thumbs/"), r"//img\1.pixhost.to/images/"),
        ),
    ),
    gone=re.compile(r"pixhost\.to/image/removed\.png"),
    verify="2026-12-20: страница картинки; галерея — по разметке миниатюр",
)

# ---- mediafire -------------------------------------------------------------------------------
# Прямая ссылка лежит в кнопке скачивания. Удалённый файл — страница «Invalid or Deleted File».
# Адреса: /file/{id}/{имя}/file, /file/{id}, короткий /?{id}.
MEDIAFIRE = RuleAdapter(
    ("mediafire.com",),
    (Css(match=re.compile(r"mediafire\.com/(?:file/|download/|\?)[a-z0-9]{8,20}(?:/[^/?#]+)*/?(?:\?.*)?$"), selector="a#downloadButton", attr="href"),),
    gone=re.compile(r"Invalid or Deleted File"),
    verify="2026-12-20: страница файла",
)

# ---- imgbb ------------------------------------------------------------------------------------
# Chevereto: полные изображения i.ibb.co/ID/name.ext; варианты размера — name.md.ext и name.th.ext.
IMGBB = RuleAdapter(
    ("ibb.co", "imgbb.com"),
    (
        Css(
            match=re.compile(r"(?:ibb\.co|imgbb\.com)/(?:album/)?[A-Za-z0-9]{7,12}(?:/[^/?#]+)?/?(?:\?.*)?$"),
            selector='img[src*="i.ibb.co/"]',
            exclude=re.compile(r"\.(?:md|th)\.[A-Za-z0-9]+$"),
        ),
    ),
    verify="",
)


# ---- Dropbox ----------------------------------------------------------------------------------
# Файл: ?dl=0 → ?raw=1. Остальные параметры (rlkey, st) обязательны — они и есть доступ к ссылке.
# Два вида адресов: старый /s/{id}/{имя} и новый /scl/fi/{id}/{имя}?rlkey=…
# Короткие ссылки db.tt не регистрируем: slap-mode дойдёт редиректами до dropbox.com и передаст адрес сюда.
async def dropbox_file(ctx: ResolveContext, url: str, m: re.Match[str]) -> ResolveResult:
    shared = URL(url)
    query = {key: value for key, value in shared.query.items() if key != "dl"}
    direct = str(shared.with_query({**query, "raw": "1"}).with_fragment(None))
    return await probe_direct(ctx, url, direct)


DROPBOX = RuleAdapter(
    ("dropbox.com",),
    (Custom(match=re.compile(r"dropbox\.com/(?:s|scl/fi)/[A-Za-z0-9]{11,}/[^/?#]+"), resolve=dropbox_file),),
    verify="",
)


# ---- Google Drive -----------------------------------------------------------------------------
GDRIVE_ID = r"(?P<id>[A-Za-z0-9_-]{20,})"
GDRIVE_UC = "https://drive.google.com/uc?export=download&id={id}"


def _js_hex_unescape(raw: str) -> str:
    """JS-строка с экранированием \\xNN (так Drive прячет listing папки) → текст UTF-8."""
    out = bytearray()
    tail = 0
    for found in re.finditer(r"\\x([0-9a-fA-F]{2})", raw):
        out += raw[tail:found.start()].encode("utf-8")
        out.append(int(found.group(1), 16))
        tail = found.end()
    out += raw[tail:].encode("utf-8")
    return out.decode("utf-8", errors="replace")


def drive_listing(html: str) -> list[tuple[str, str, str]]:
    """Файлы папки из window['_DRIVE_ivd']: (id, имя, mime). Папки и документы Google отсеиваются."""
    found = re.search(r"window\['_DRIVE_ivd'\]\s*=\s*'([^']+)'", html)
    if not found:
        return []
    try:
        entries = json.loads(_js_hex_unescape(found.group(1)))[0]
    except (ValueError, IndexError, TypeError):
        return []
    files = []
    for entry in entries:
        if not (isinstance(entry, list) and len(entry) > 12 and isinstance(entry[0], str) and isinstance(entry[2], str) and isinstance(entry[3], str)):
            continue
        if not entry[3].startswith("application/vnd.google-apps."):  # папки, Docs/Sheets — не файлы
            files.append((entry[0], entry[2], entry[3]))
    return files


async def gdrive_file(ctx: ResolveContext, url: str, m: re.Match[str]) -> ResolveResult:
    """Небольшой файл отдаётся сразу. Крупный — через страницу «не удалось проверить на вирусы»:
    форма «Скачать в любом случае» и есть прямая ссылка. Тело медиа не читается."""
    file_id = m["id"]
    resp = await ctx.walk(GDRIVE_UC.format(id=file_id), max_bytes=262_144)
    if not resp.ok:
        return ResolveResult(url, Status.ERROR, final_url=url, error=resp.error, error_kind=resp.error_kind)
    if resp.status == 200 and resp.is_media:
        return _ok(url, url, [MediaLink(GDRIVE_UC.format(id=file_id), resp.mime, name_from_disposition(resp.disposition))])
    if resp.status != 200:
        return page_verdict(url, resp)
    form = first_form(resp.text, resp.url, contains="/download")
    if form is None:  # страница без формы: доступ закрыт, квота исчерпана, файл удалён
        return page_verdict(url, resp)
    name = re.search(r'class="uc-name-size"[^>]*>\s*<a[^>]*>(.*?)\s*(?:\([^)]*\))?\s*</a>', resp.text, re.S)
    direct = f"{form.action}?{urlencode(form.fields)}"
    file = name.group(1).strip() if name else None
    return _ok(url, url, [MediaLink(direct, "", file)] if media_type(direct, "", file) is not OTHER else [])


async def gdrive_folder(ctx: ResolveContext, url: str, m: re.Match[str]) -> ResolveResult:
    """Папка: listing встроен в страницу (до нескольких сотен файлов); по файлам не ходим."""
    resp = await ctx.step(f"https://drive.google.com/drive/folders/{m['id']}")
    if not resp.ok or resp.status != 200:
        return page_verdict(url, resp)
    links = []
    for file_id, name, mime in drive_listing(resp.text):
        link = GDRIVE_UC.format(id=file_id)
        if media_type(link, mime, name) is not OTHER:
            links.append(MediaLink(link, mime, name))
    return _ok(url, url, links)


GDRIVE = RuleAdapter(
    ("drive.google.com",),
    (
        Custom(match=re.compile(r"drive\.google\.com/file/d/" + GDRIVE_ID), resolve=gdrive_file),
        Custom(match=re.compile(r"drive\.google\.com/(?:drive/)?folders/" + GDRIVE_ID), resolve=gdrive_folder),
    ),
    verify="2026-12-20: страница файла, страница подтверждения, папка",
)

# ---- MEGA -------------------------------------------------------------------------------------
# Имена файлов шифрованы: один запрос листинга + расшифровка атрибутов ключом из ссылки (adapters/mega).
# Ссылка на файл папки — /folder/{папка}#{ключ}/file/{файл}: по своему handle файл API не отдаёт.
# Отдельный файл (/file/{handle}#{ключ}) и ссылки старого вида (#F!…!…, #!…!…) правилами не проверялись вживую.
MEGA = RuleAdapter(
    ("mega.nz", "mega.io", "mega.co.nz"),
    (
        Custom(match=LEGACY_LINK, resolve=legacy_mega),
        Custom(match=FOLDER_LINK, resolve=mega_folder),
        Custom(match=FILE_LINK, resolve=mega_file),
    ),
    verify="2026-12-20: листинг папки и расшифровка имён",
)

HOSTS: tuple[RuleAdapter, ...] = (
    PIXELDRAIN, POSTIMAGES, PIXHOST, MEDIAFIRE, IMGBB, DROPBOX, GDRIVE, MEGA,
)
