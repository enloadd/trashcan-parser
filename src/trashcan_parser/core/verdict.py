"""Вердикт по странице: общий для slap-mode и хостовых адаптеров.

Порядок важен: сначала «ответа нет» и «сама ссылка — медиа», затем щит/CAPTCHA и коды, и только потом
поиск медиа — страница с CAPTCHA-виджетом, но с медиа, рабочая.
"""
from __future__ import annotations

from .detect import detect_captcha, detect_shield
from .html import declared_media, extract_media_urls
from .models import EMPTY_PAGE, KIND_SERVER, MediaLink, ResolveResult, Response, Status

#: Страница короче — пустая (мёртвая), а не «медиа не нашлось». Пустую страницу движок подтверждает вторым прокси.
EMPTY_BODY_CHARS = 64


def page_media(resp: Response) -> list[MediaLink]:
    """Медиа страницы: сначала объявленные хостом (og:image, og:video, <video>), затем regex по всему телу."""
    links = declared_media(resp.text, resp.url)
    seen = {link.url for link in links}
    links += [link for link in extract_media_urls(resp.text) if link.url not in seen]
    return links


def page_verdict(url: str, resp: Response) -> ResolveResult:
    if not resp.ok:
        return ResolveResult(url, Status.ERROR, final_url=resp.url, error=resp.error, error_kind=resp.error_kind)
    if resp.is_media:  # сама ссылка — прямая: тело не качали, тип известен из Content-Type
        return ResolveResult(url, Status.OK, final_url=resp.url, media=[MediaLink(resp.url, resp.mime)])
    shield = detect_shield(resp.text)
    if shield:  # антибот-щит отвечает и 200, и 403/503 — в любом случае хост отверг этот прокси
        return ResolveResult(url, Status.BANNED, final_url=resp.url, error=f"shield: {shield}")
    if resp.status in (403, 429):
        return ResolveResult(url, Status.BANNED, final_url=resp.url, error=f"http {resp.status}")
    if resp.status >= 500:
        return ResolveResult(url, Status.ERROR, final_url=resp.url, error=f"http {resp.status}", error_kind=KIND_SERVER)
    if resp.status >= 400:
        return ResolveResult(url, Status.DEAD, final_url=resp.url, error=f"http {resp.status}")
    links = page_media(resp)
    if links:
        return ResolveResult(url, Status.OK, final_url=resp.url, media=links)
    captcha = detect_captcha(resp.text)
    if captcha:  # медиа нет, зато есть CAPTCHA — страница закрыта проверкой
        return ResolveResult(url, Status.BANNED, final_url=resp.url, error=f"captcha: {captcha}")
    if len(resp.text.strip()) < EMPTY_BODY_CHARS:
        return ResolveResult(url, Status.DEAD, final_url=resp.url, error=EMPTY_PAGE)
    return ResolveResult(url, Status.NO_MEDIA, final_url=resp.url)
