"""Тип медиа по ссылке: расширение → Content-Type → имя файла. Общая таблица для движка, адаптеров и маркировщика."""
from __future__ import annotations

from urllib.parse import unquote

from yarl import URL

EXTENSIONS = {
    ".jpg": "photo", ".jpeg": "photo", ".png": "photo", ".webp": "photo", ".gif": "gif",
    ".avif": "photo", ".bmp": "photo", ".heic": "photo", ".tiff": "photo",
    ".mp4": "video", ".mkv": "video", ".webm": "video", ".mov": "video", ".m4v": "video",
    ".avi": "video", ".mpg": "video", ".mpeg": "video", ".wmv": "video", ".flv": "video",
    ".ts": "video", ".m3u8": "video",
}
OTHER = "other"


def type_by_name(name: str | None) -> str | None:
    if name and "." in name:
        return EXTENSIONS.get("." + name.rsplit(".", 1)[-1].lower())
    return None


def media_type(url: str, content_type: str = "", file_name: str | None = None) -> str:
    """Расширение надёжнее заголовка (gif vs photo); без расширения смотрим Content-Type ответа.

    file_name — когда хост сообщил имя файла, а в самой ссылке расширения нет (/api/file/abc123).
    """
    kind = type_by_name(URL(url).path.rsplit("/", 1)[-1]) or type_by_name(file_name)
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


def file_name_of(url: str, file_name: str | None = None) -> str | None:
    """Имя файла: сначала то, что назвал хост, иначе последний сегмент пути, если у него есть расширение."""
    if file_name:
        return file_name
    name = URL(url).path.rsplit("/", 1)[-1]
    return unquote(name) if "." in name else None
