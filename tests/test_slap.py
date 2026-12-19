"""Slap-mode: выдёргивает медиа-ссылки из мусорного HTML/JS и распознаёт антибот-заглушки."""
from __future__ import annotations

from trashcan_parser.adapters.slap import extract_media_urls, page_verdict
from trashcan_parser.core.models import Page, ResolveResult, Response, Status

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


def verdict_with(text: str, status: int = 200) -> ResolveResult:
    page = Page(Response(url="http://x.test/", status=status, content_type="text/html", body=text.encode()), [])
    return page_verdict("http://x.test/", page)


CF_CHALLENGE = (
    "<html><head><title>Just a moment...</title></head><body><div class='cf-turnstile'></div>"
    "<script>window._cf_chl_opt = {cvId: '3'};</script></body></html>"
)
FILLER = "lorem ipsum dolor sit amet " * 20


def test_shield_page_is_banned_even_with_http_200():
    result = verdict_with(CF_CHALLENGE)

    assert (result.status, result.error) == (Status.BANNED, "shield: _cf_chl_opt")


def test_cloudflare_challenge_with_503_is_banned_not_server_error():
    """5xx от щита — не «упал хост», а «хост отверг прокси»: другой прокси может пройти."""
    assert verdict_with(CF_CHALLENGE, status=503).status is Status.BANNED


def test_captcha_gate_without_media_is_banned():
    result = verdict_with(f"<html><body><form><div class='g-recaptcha'></div>{FILLER}</form></body></html>")

    assert (result.status, result.error) == (Status.BANNED, "captcha: g-recaptcha")


def test_page_with_media_and_a_captcha_widget_is_still_ok():
    """Виджет CAPTCHA бывает на обычных страницах (форма загрузки): медиа найдено — страница рабочая."""
    result = verdict_with(f"<html><body><img src='https://cdn.example.test/a.jpg'><div class='g-recaptcha'></div>{FILLER}</body></html>")

    assert result.status is Status.OK and result.media[0].url == "https://cdn.example.test/a.jpg"


def test_cloudflare_javascript_detection_on_a_normal_page_is_not_a_shield():
    """Скрипт challenge-platform/jsd Cloudflare вставляет и в обычные страницы — маркером он не является."""
    result = verdict_with(f"<html><body><script src='/cdn-cgi/challenge-platform/scripts/jsd/main.js'></script>{FILLER}</body></html>")

    assert result.status is Status.NO_MEDIA
