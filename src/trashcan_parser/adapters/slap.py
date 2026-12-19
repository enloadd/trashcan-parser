"""Slap-mode: незнакомый хост. Цепочка редиректов общим движком + regex по всему телу страницы."""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

from ..core.detect import detect_captcha, detect_shield
from ..core.models import EMPTY_PAGE, KIND_SERVER, MediaLink, Page, ResolveResult, Status

if TYPE_CHECKING:
    from ..core.resolver import ResolveContext

#: Расширения фото и видео. Приоритет проекта — фото/видео, аудио и архивы не тянем.
_EXTENSIONS = (
    "jpe?g|png|gif|webp|avif|bmp|heic|tiff|"
    "mp4|mkv|webm|mov|m4v|avi|mpg|mpeg|wmv|flv|ts|m3u8"
)
MEDIA_URL_RE = re.compile(
    rf"""(?ix)
    https?://[^\s"'<>\\]+?      # хвост режем по первому подходящему расширению
    \.(?:{_EXTENSIONS})
    (?:\?[^\s"'<>\\]*)?         # query-string целиком
    (?![\w./-])                 # после расширения не идёт продолжение имени (a.jpg.php — не фото)
    """
)
#: Страница короче — пустая (мёртвая), а не «медиа не нашлось». Пустую страницу движок подтверждает вторым прокси.
EMPTY_BODY_CHARS = 64


def extract_media_urls(text: str) -> list[MediaLink]:
    """Все медиа-ссылки из текста, без повторов, в порядке появления."""
    seen: set[str] = set()
    out: list[MediaLink] = []
    for match in MEDIA_URL_RE.finditer(text):
        url = match.group(0).replace("&amp;", "&")  # в HTML query-string экранирован
        if url not in seen:
            seen.add(url)
            out.append(MediaLink(url))
    return out


def page_verdict(url: str, page: Page) -> ResolveResult:
    """Вердикт по финальной странице цепочки. Общий для slap-mode и хостовых адаптеров."""
    resp = page.response
    base = {"final_url": resp.url, "hops": page.hops}
    if not resp.ok:
        return ResolveResult(url, Status.ERROR, error=resp.error, error_kind=resp.error_kind, **base)
    if resp.is_media:  # сама ссылка — прямая: тело не качали, тип известен из Content-Type
        return ResolveResult(url, Status.OK, media=[MediaLink(resp.url, resp.mime)], **base)
    shield = detect_shield(resp.text)
    if shield:  # антибот-щит отвечает и 200, и 403/503 — в любом случае хост отверг этот прокси
        return ResolveResult(url, Status.BANNED, error=f"shield: {shield}", **base)
    if resp.status in (403, 429):
        return ResolveResult(url, Status.BANNED, error=f"http {resp.status}", **base)
    if resp.status >= 500:
        return ResolveResult(url, Status.ERROR, error=f"http {resp.status}", error_kind=KIND_SERVER, **base)
    if resp.status >= 400:
        return ResolveResult(url, Status.DEAD, error=f"http {resp.status}", **base)
    links = extract_media_urls(resp.text)
    if links:
        return ResolveResult(url, Status.OK, media=links, **base)
    captcha = detect_captcha(resp.text)
    if captcha:  # медиа нет, зато есть CAPTCHA — страница закрыта проверкой
        return ResolveResult(url, Status.BANNED, error=f"captcha: {captcha}", **base)
    if len(resp.text.strip()) < EMPTY_BODY_CHARS:
        return ResolveResult(url, Status.DEAD, error=EMPTY_PAGE, **base)
    return ResolveResult(url, Status.NO_MEDIA, **base)


class SlapAdapter:
    hosts: tuple[str, ...] = ()

    async def resolve(self, ctx: ResolveContext, url: str) -> ResolveResult:
        return page_verdict(url, await ctx.walk(url))
