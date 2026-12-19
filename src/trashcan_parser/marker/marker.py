"""Маркировка по прямой ссылке: расширение → Content-Type → имя файла. Regex-пак тегов контента — Фаза 4."""
from __future__ import annotations

from urllib.parse import unquote

from yarl import URL

from ..core.models import MediaItem, MediaLink

EXTENSIONS = {
    ".jpg": "photo", ".jpeg": "photo", ".png": "photo", ".webp": "photo", ".gif": "gif",
    ".avif": "photo", ".bmp": "photo", ".heic": "photo", ".tiff": "photo",
    ".mp4": "video", ".mkv": "video", ".webm": "video", ".mov": "video", ".m4v": "video",
    ".avi": "video", ".mpg": "video", ".mpeg": "video", ".wmv": "video", ".flv": "video",
    ".ts": "video", ".m3u8": "video",
}
OTHER = "other"


def media_type(url: str, content_type: str = "") -> str:
    """Расширение надёжнее заголовка (gif vs photo); без расширения смотрим Content-Type ответа."""
    name = URL(url).path.rsplit("/", 1)[-1]
    if "." in name:
        kind = EXTENSIONS.get("." + name.rsplit(".", 1)[-1].lower())
        if kind:
            return kind
    mime = content_type.partition(";")[0].strip().lower()
    if mime == "image/gif":
        return "gif"
    if mime.startswith("image/"):
        return "photo"
    if mime.startswith("video/"):
        return "video"
    return OTHER


def file_name(url: str) -> str | None:
    """Последний сегмент пути, если у него есть расширение."""
    name = URL(url).path.rsplit("/", 1)[-1]
    return unquote(name) if "." in name else None


class Marker:
    """Фаза 0: тип (photo/video/gif). Фаза 4 добавит regex-пак по имени файла и og:title."""

    def item(self, link: MediaLink) -> MediaItem:
        kind = media_type(link.url, link.content_type)
        return MediaItem(direct_url=link.url, media_type=kind, file_name=file_name(link.url), tags=[kind] if kind != OTHER else [])
