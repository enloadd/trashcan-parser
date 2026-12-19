"""Разбор страницы: объявленные хостом медиа, формы шагов, редиректы без HTTP-кодa."""
from __future__ import annotations

from trashcan_parser.core.html import absolutize, declared_media, extract_media_urls, first_form, redirect_target


def test_declared_media_goes_video_first_then_images_and_resolves_relative_urls():
    html = """
    <html><head>
      <meta property="og:image" content="https://cdn.test/a/pic.jpg">
      <meta property="og:image" content="/pics/second.png">
      <meta property="og:image:secure_url" content="https://cdn.test/a/pic.jpg">
      <meta name="twitter:image" content="//cdn.test/a/pic.jpg">
      <meta property="og:video" content="/v/clip.mp4">
      <meta property="og:title" content="Gallery">
    </head><body>
      <video poster="/thumbs/cover.jpg"><source src="/v/hls.m3u8" type="application/x-mpegURL"></video>
      <img src="/icons/logo.png">
    </body></html>
    """

    assert [(link.url, link.content_type) for link in declared_media(html, "https://host.test/page/1")] == [
        ("https://host.test/v/clip.mp4", ""),
        ("https://host.test/v/hls.m3u8", "application/x-mpegURL"),
        ("https://host.test/thumbs/cover.jpg", ""),
        ("https://cdn.test/a/pic.jpg", ""),
        ("https://host.test/pics/second.png", ""),
    ]  # логотип из <img> не взят: og:twitter дубликаты и http/https-дубликат схлопнуты


def test_declared_media_ignores_non_links_and_garbage():
    html = '<meta property="og:image" content="data:image/png;base64,AAAA"><meta property="og:image" content="javascript:void(0)">'

    assert declared_media(html, "https://host.test/") == []
    assert declared_media("", "https://host.test/") == [] and declared_media("<<<broken", "https://host.test/") == []


def test_regex_extraction_matches_the_old_contract():
    text = 'var s = "https://cdn.test/v/clip.mp4?token=1&amp;t=2"; <img src="https://cdn.test/v/clip.mp4?token=1&amp;t=2">'

    assert [link.url for link in extract_media_urls(text)] == ["https://cdn.test/v/clip.mp4?token=1&t=2"]


def test_absolutize_drops_non_links_and_keeps_valid_ones():
    base = "https://host.test/dir/page.html"
    assert absolutize("../up.jpg", base) == "https://host.test/up.jpg"
    assert absolutize("//cdn.test/x.png", base) == "https://cdn.test/x.png"
    assert absolutize("https://x.test/a?b=1&amp;c=2", base) == "https://x.test/a?b=1&c=2"
    assert [absolutize(bad, base) for bad in ("", "#top", "javascript:void(0)", "data:,x", "http://[::1")] == [""] * 5


def test_first_form_returns_action_method_and_hidden_fields():
    html = """
    <form action="/search" method="get"><input name="q"></form>
    <form method="POST" action="https://short.test/go/abc12">
      <input type="text" name="ignored" value="x">
      <input type="hidden" name="_token" value="tok1">
      <INPUT TYPE="HIDDEN" NAME="ref" VALUE="0">
    </form>
    """

    form = first_form(html, "https://short.test/abc12")

    assert (form.action, form.method, form.fields) == ("https://short.test/search", "GET", {})
    second = first_form(html, "https://short.test/abc12", contains="/go/")
    assert (second.action, second.method, second.fields) == ("https://short.test/go/abc12", "POST", {"_token": "tok1", "ref": "0"})
    assert first_form("<p>no forms</p>", "https://short.test/") is None
    assert first_form('<form action="javascript:void(0)"></form>', "https://short.test/") is None


def test_redirect_target_from_meta_refresh_and_js():
    assert redirect_target('<meta http-equiv="refresh" content="0; url=https://target.test/a">') == "https://target.test/a"
    assert redirect_target('<script>location.href = "https://target.test/b";</script>') == "https://target.test/b"


def test_redirect_target_variants():
    cases = {
        "<script>window.location.replace('https://t.test/c');</script>": "https://t.test/c",
        "<script>top.location.assign(\"https://t.test/d\");</script>": "https://t.test/d",
        '<script>window.open( "https://t.test/e" , "_self")</script>': "https://t.test/e",
        "<script>document.location['href'] = 'https://t.test/f'</script>": "https://t.test/f",
        "<meta content='5; https://t.test/g' http-equiv='refresh'>": "https://t.test/g",
    }
    for html, expected in cases.items():
        assert redirect_target(html) == expected, html
    assert redirect_target("<html><body>no redirect here</body></html>") is None
