"""Разбор страницы: мета-теги и CSS-селекторы (selectolax, бэкенд lexbor) + regex по всему телу.

Общий для slap-mode и хостовых адаптеров: всё, что не зависит от конкретного хоста, живёт здесь.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from selectolax.lexbor import LexborHTMLParser
from yarl import URL

from .models import MediaLink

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

#: Мета-теги, где хост сам объявляет свои медиа, от более точных к менее точным.
VIDEO_META_KEYS = ("og:video", "og:video:url", "og:video:secure_url", "twitter:player:stream")
IMAGE_META_KEYS = (
    "og:image", "og:image:url", "og:image:secure_url", "twitter:image", "twitter:image:src",
    "twitter:player",  # карточка плеера: почти всегда MP4
)
_NOT_A_LINK = ("#", "javascript:", "data:", "mailto:", "blob:")

_LOCATION_RE = re.compile(
    r"""(?ix)
    (?:location | (?:window | top | self | document) \. location)
    (?: \. href \s* | \. replace \s*\( \s* | \. assign \s*\( \s* | \[ ['"] href ['"] \] \s* )
    =? \s*
    ['"] (?P<url> [^'"\s<>]+ ) ['"]
    """
)
_WINDOW_OPEN_RE = re.compile(r"""(?ix) window \. open \s* \( \s* ['"] (?P<url> [^'"\s<>]+ ) ['"]""")
_META_REFRESH_RE = re.compile(r"""(?ix) <meta [^>]+ http-equiv \s* = \s* ['"]? refresh ['"]? [^>]* >""")
_META_CONTENT_RE = re.compile(r"""(?ix) content \s* = \s* (?P<q> ['"] ) (?P<c> [^'"]* ) (?P=q)""")
_META_URL_PREFIX_RE = re.compile(r"""(?ix) ^ url \s* = \s*""")


def parse(html: str) -> LexborHTMLParser:
    return LexborHTMLParser(html)


def extract_media_urls(text: str) -> list[MediaLink]:
    """Все медиа-ссылки из текста (HTML, JS, JSON — без разбора), без повторов, в порядке появления."""
    seen: set[str] = set()
    out: list[MediaLink] = []
    for match in MEDIA_URL_RE.finditer(text):
        url = match.group(0).replace("&amp;", "&")  # в HTML query-string экранирован
        if url not in seen:
            seen.add(url)
            out.append(MediaLink(url))
    return out


def absolutize(href: str, base: str) -> str:
    """Ссылка из страницы → абсолютная. Не ссылка (data:, javascript:, #) — пустая строка."""
    href = (href or "").strip().replace("&amp;", "&")
    if not href or href.startswith(_NOT_A_LINK):
        return ""
    try:
        url = URL(base).join(URL(href, encoded=True))
    except ValueError:
        return ""
    return str(url) if url.host else ""


def _meta(tree: LexborHTMLParser) -> dict[str, list[str]]:
    """property/name метатега → все его content (og:image встречается и по несколько раз)."""
    tags: dict[str, list[str]] = {}
    for node in tree.css("meta[property], meta[name]"):
        key = (node.attributes.get("property") or node.attributes.get("name") or "").strip().lower()
        content = (node.attributes.get("content") or "").strip()
        if key and content:
            tags.setdefault(key, []).append(content)
    return tags


def declared_media(html: str, base_url: str) -> list[MediaLink]:
    """Медиа, которые страница объявляет сама: og:image/og:video, twitter-карточки, <video>/<source> с poster.

    Без <img src>: логотипы, иконки и баннеры — не контент; их разбирают правила конкретных хостов.
    """
    out: list[MediaLink] = []
    seen: set[str] = set()

    def add(href: str | None, content_type: str = "") -> None:
        url = absolutize(href or "", base_url)
        if url and url not in seen:
            seen.add(url)
            out.append(MediaLink(url, content_type.partition(";")[0].strip()))

    tree = parse(html)
    tags = _meta(tree)
    for key in VIDEO_META_KEYS:
        for content in tags.get(key, ()):
            add(content)
    for node in tree.css("video[src], video source[src], picture source[srcset]"):
        # srcset перечисляет кандидатов через запятую («a.png 1x, b.png 2x») — берём первого
        first_candidate = node.attributes.get("srcset", "").partition(",")[0].split()
        add(node.attributes.get("src") or (first_candidate[0] if first_candidate else None), node.attributes.get("type", ""))
    for node in tree.css("video[poster]"):
        add(node.attributes.get("poster"))
    for key in IMAGE_META_KEYS:
        for content in tags.get(key, ()):
            add(content)
    return out


@dataclass(frozen=True, slots=True)
class Form:
    action: str  # абсолютный адрес
    method: str  # GET | POST
    fields: dict[str, str]  # hidden-поля формы: токены и параметры потока


def first_form(html: str, base_url: str, *, contains: str = "") -> Form | None:
    """Первая форма на странице (или первая, чей action содержит `contains`) — шаги шортнеров устроены так."""
    for form in parse(html).css("form[action]"):
        action = absolutize(form.attributes.get("action", ""), base_url)
        if not action or (contains and contains not in action):
            continue
        fields = {
            node.attributes["name"]: node.attributes.get("value", "")
            for node in form.css("input[type='hidden'][name]")
        }
        method = (form.attributes.get("method") or "GET").strip().upper()
        return Form(action, "POST" if method == "POST" else "GET", fields)
    return None


def redirect_target(html: str) -> str | None:
    """Куда ведёт страница без HTTP-редиректа: meta refresh, location.href/replace/assign, window.open."""
    for tag in _META_REFRESH_RE.findall(html):
        content = _META_CONTENT_RE.search(tag)
        if content:  # «5; url=https://…» или «0; https://…» — часть после задержки
            target = content.group("c").partition(";")[2].strip().strip("'\"")
            if target := _META_URL_PREFIX_RE.sub("", target):
                return target
    for pattern in (_LOCATION_RE, _WINDOW_OPEN_RE):
        match = pattern.search(html)
        if match:
            return match.group("url")
    return None
