"""Slap-mode: выдёргивает медиа-ссылки из мусорного HTML/JS."""
from __future__ import annotations

from trashcan_parser.adapters.slap import extract_media_urls

JUNK = r"""
<div class='x' style="background:url('https://cdn.example.test/a/pic.JPG')">
<img src=https://cdn.example.test/a/pic.JPG>          <!-- дубль -->
<video src="https://cdn.example.test/v/clip.mp4?token=1&amp;t=2"></video>
<script>var s = "https://cdn.example.test/v/clip.mp4?token=1&amp;t=2";</script>
<a href="https://cdn.example.test/notes.jpg.php">не картинка</a>
<a href="https://cdn.example.test/a/photo.jpeg,">запятая вне ссылки</a>
<img src="/relative/insta.png"> <img src="//protocol/relative.webm">
http://cdn.example.test/animated.gif,
https://cdn.example.test/stream/master.m3u8
https://cdn.example.test/song.mp3 https://cdn.example.test/archive.zip
"""


def test_extracts_only_absolute_media_urls_in_order_without_duplicates():
    assert [link.url for link in extract_media_urls(JUNK)] == [
        "https://cdn.example.test/a/pic.JPG",
        "https://cdn.example.test/v/clip.mp4?token=1&t=2",
        "https://cdn.example.test/a/photo.jpeg",
        "http://cdn.example.test/animated.gif",
        "https://cdn.example.test/stream/master.m3u8",
    ]


def test_plain_text_yields_nothing():
    assert extract_media_urls("just text, no links here") == []
