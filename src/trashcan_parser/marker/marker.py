"""Маркировка по прямой ссылке: расширение → Content-Type → имя файла. Regex-пак тегов контента — Фаза 4."""
from __future__ import annotations

from ..core.media import OTHER, file_name_of, media_type
from ..core.models import MediaItem, MediaLink


class Marker:
    """Фаза 0–2: тип (photo/video/gif). Фаза 4 добавит regex-пак по имени файла и og:title."""

    def item(self, link: MediaLink) -> MediaItem:
        kind = media_type(link.url, link.content_type, link.file_name)
        return MediaItem(
            direct_url=link.url,
            media_type=kind,
            file_name=file_name_of(link.url, link.file_name),
            tags=[kind] if kind != OTHER else [],
        )
