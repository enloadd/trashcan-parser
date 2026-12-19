"""Маркировка: тип медиа без скачивания файла."""
from __future__ import annotations

import pytest

from trashcan_parser.core.media import file_name_of, media_type
from trashcan_parser.core.models import MediaLink
from trashcan_parser.marker.marker import Marker


@pytest.mark.parametrize(
    ("url", "content_type", "expected"),
    [
        ("https://x/a.jpg", "", "photo"),
        ("https://x/a.JPEG", "", "photo"),
        ("https://x/a.gif", "", "gif"),
        ("https://x/a.mp4?token=1", "", "video"),
        ("https://x/a.webm#t=2", "", "video"),
        ("https://x/a.m3u8", "", "video"),
        ("https://x/file/abc123", "video/mp4", "video"),  # без расширения — по Content-Type ответа
        ("https://x/file/abc123", "image/gif", "gif"),
        ("https://x/file/abc123", "", "other"),
        ("https://x/a.mp4.php", "", "other"),
    ],
)
def test_media_type(url, content_type, expected):
    assert media_type(url, content_type) == expected


def test_file_name_is_last_path_segment_with_extension():
    assert file_name_of("https://x/dir/my%20photo.jpg?x=1") == "my photo.jpg"
    assert file_name_of("https://x/dir/") is None
    assert file_name_of("https://x/file/abc123") is None


def test_host_supplied_file_name_wins_over_extensionless_link():
    """pixeldrain: прямая ссылка /api/file/abc123 без расширения — тип и имя даёт info-эндпоинт."""
    item = Marker().item(MediaLink("https://pixeldrain.com/api/file/abc123", "image/png", "shot.png"))

    assert (item.media_type, item.file_name, item.tags) == ("photo", "shot.png", ["photo"])
    assert Marker().item(MediaLink("https://x/file/abc123", "", "clip.mp4")).media_type == "video"


def test_marker_item_carries_type_tag():
    item = Marker().item(MediaLink("https://x/a.gif"))
    assert (item.media_type, item.file_name, item.tags) == ("gif", "a.gif", ["gif"])
    assert Marker().item(MediaLink("https://x/file/abc123")).tags == []
