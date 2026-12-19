"""Rule driver: виды правил и порядок перебора — от дешёвых к дорогим, стоп на первом попадании."""
from __future__ import annotations

import json
import re

from fakes import FakeTransport

from trashcan_parser.adapters.driver import Css, Custom, Direct, Json, Regex, RuleAdapter, probe_direct
from trashcan_parser.adapters.hosts import DROPBOX, GDRIVE, drive_listing
from trashcan_parser.adapters.registry import Registry
from trashcan_parser.adapters.slap import SlapAdapter
from trashcan_parser.core.models import MediaLink, Response, ResolveResult, Status
from trashcan_parser.core.resolver import ResolveContext


def make_ctx(handler) -> ResolveContext:
    if isinstance(handler, FakeTransport):
        transport = handler
    else:
        transport = FakeTransport(handler)
    return ResolveContext(transport, None, 5, 100_000, Registry(SlapAdapter()))


def routed(table: dict, default=None) -> FakeTransport:
    """Транспорт, отвечающий по URL; значение — Response, функция (url) → Response или байты/строка тела."""

    def handler(proxy, url):
        found = table.get(url, default)
        if found is None:
            return Response(url=url, error="timeout", error_kind="timeout")
        if callable(found):
            return found(url)
        if isinstance(found, (str, bytes)):
            return html(url, found)
        return found

    return FakeTransport(handler)


def html(url: str, body: str, status: int = 200) -> Response:
    return Response(url=url, status=status, content_type="text/html; charset=utf-8", body=body.encode() if isinstance(body, str) else body)


def media(url: str, mime: str = "image/jpeg", disposition: str | None = None, status: int = 200) -> Response:
    return Response(url=url, status=status, content_type=mime, is_media=mime.startswith(("image/", "video/")), disposition=disposition)


# ---- Direct -----------------------------------------------------------------------------------


async def test_direct_builds_link_from_url_and_probes_it_with_head():
    """Тип, имя и живость — из HEAD без тела: файл не качается."""
    direct = "https://dl.test/file/abc123"
    transport = routed({direct: media(direct, "video/mp4", 'attachment; filename="clip.mp4"')})
    rule = Direct(match=re.compile(r"host\.test/f/(?P<id>\w+)"), url="https://dl.test/file/{id}")

    result = await rule.apply(make_ctx(transport), "https://host.test/f/abc123", rule.match.search("https://host.test/f/abc123"))

    assert (result.status, result.media) == (Status.OK, [MediaLink(direct, "video/mp4", "clip.mp4")])
    assert [(who, method, hit, data) for who, method, hit, data in transport.requests] == [("direct", "HEAD", direct, None)]


async def test_direct_falls_back_to_get_when_head_is_unsupported():
    direct = "https://dl.test/a.jpg"
    calls = {"n": 0}

    def handler(proxy, url):  # HEAD → 405 (хост не умеет HEAD), повтор GET → картинка
        calls["n"] += 1
        return media(url, "image/jpeg", status=405 if calls["n"] == 1 else 200)

    rule = Direct(match=re.compile(r"h\.test/(?P<id>\w+)"), url=direct)
    result = await rule.apply(make_ctx(FakeTransport(handler)), "https://h.test/a", rule.match.search("https://h.test/a"))

    assert result.status is Status.OK and calls["n"] == 2


async def test_direct_page_instead_of_file_is_dead_not_no_media():
    """Dropbox на удалённые ссылки отвечает 200 страницей: это dead, а не «медиа нет»."""
    direct = "https://dl.test/gone.jpg"
    transport = routed({direct: lambda url: html(url, "<html>Sorry, this link is no longer available</html>")})
    rule = Direct(match=re.compile(r"h\.test/(?P<id>\w+)"), url=direct)

    result = await rule.apply(make_ctx(transport), "https://h.test/gone", rule.match.search("https://h.test/gone"))

    assert (result.status, result.error) == (Status.DEAD, "direct link serves a page, not a file")


async def test_direct_non_media_and_missing():
    archive = Direct(match=re.compile(r"h\.test/(?P<id>\w+)"), url="https://dl.test/{id}.zip")
    zip_resp = routed({"https://dl.test/pack.zip": media("https://dl.test/pack.zip", "application/zip")})
    gone = Direct(match=re.compile(r"h\.test/(?P<id>\w+)"), url="https://dl.test/{id}.jpg")
    missing = routed({"https://dl.test/lost.jpg": lambda url: html(url, "Not Found", status=404)})

    not_media = await archive.apply(make_ctx(zip_resp), "https://h.test/pack", archive.match.search("https://h.test/pack"))
    dead = await gone.apply(make_ctx(missing), "https://h.test/lost", gone.match.search("https://h.test/lost"))

    assert not_media.status is Status.NO_MEDIA and (dead.status, dead.error) == (Status.DEAD, "http 404")


async def test_direct_transport_failure_is_error_with_kind():
    rule = Direct(match=re.compile(r"h\.test/(?P<id>\w+)"), url="https://dl.test/{id}.jpg")

    result = await rule.apply(make_ctx(routed({})), "https://h.test/a", rule.match.search("https://h.test/a"))

    assert (result.status, result.error_kind) == (Status.ERROR, "timeout")


async def test_direct_without_probe_takes_link_on_faith():
    rule = Direct(match=re.compile(r"h\.test/(?P<id>\w+)"), url="https://dl.test/{id}.png", probe=False)

    result = await rule.apply(make_ctx(routed({})), "https://h.test/x", rule.match.search("https://h.test/x"))

    assert result.status is Status.OK and result.media[0].url == "https://dl.test/x.png"


# ---- Json -------------------------------------------------------------------------------------


async def test_json_single_object_and_list_filter_non_media():
    page = "https://h.test/f/abc"
    single = Json(
        match=re.compile(r"h\.test/f/(?P<id>\w+)"),
        endpoint="https://api.test/info/{id}",
        url="https://api.test/file/{id}",
    )
    ctx = make_ctx(routed({"https://api.test/info/abc": lambda url: html(url, '{"success":true,"id":"abc","name":"a.mp4","mime_type":"video/mp4"}')}))

    result = await single.apply(ctx, page, single.match.search(page))

    assert result.status is Status.OK and [(link.url, link.content_type, link.file_name) for link in result.media] == [
        ("https://api.test/file/abc", "video/mp4", "a.mp4"),
    ]
    listing = Json(match=re.compile(r"h\.test/l/(?P<id>\w+)"), endpoint="https://api.test/list/{id}", items="data.files", url="https://api.test/file/{id}")
    body = '{"success":true,"data":{"files":[{"id":"i1","name":"p.jpg","mime_type":"image/jpeg"},{"id":"z1","name":"a.zip","mime_type":"application/zip"},{"id":"v1","name":"c.webm","mime_type":"video/webm"},{"id":"i1","name":"p.jpg","mime_type":"image/jpeg"}]}}'
    ctx = make_ctx(routed({"https://api.test/list/L": lambda url: html(url, body)}))

    result = await listing.apply(ctx, "https://h.test/l/L", listing.match.search("https://h.test/l/L"))

    assert [link.url for link in result.media] == ["https://api.test/file/i1", "https://api.test/file/v1"]  # архив и дубль отсеяны


async def test_json_api_failures_map_to_verdicts():
    rule = Json(match=re.compile(r"h\.test/f/(?P<id>\w+)"), endpoint="https://api.test/info/{id}", url="https://api.test/file/{id}")
    cases = {
        '{"success":false,"value":"not_found","message":"gone"}': (Status.DEAD, "not_found", "ok"),
        '{"success":false,"value":"file_rate_limited_captcha_required"}': (Status.BANNED, "file_rate_limited_captcha_required", "ok"),
        '{"success":false,"value":"internal"}': (Status.ERROR, "internal", "server"),
    }
    for body, (status, error, kind) in cases.items():
        code = 404 if status is Status.DEAD else 503 if status is Status.ERROR else 403
        ctx = make_ctx(routed({"https://api.test/info/x": lambda url, body=body, code=code: html(url, body, status=code)}))
        result = await rule.apply(ctx, "https://h.test/f/x", rule.match.search("https://h.test/f/x"))
        assert (result.status, result.error, result.error_kind) == (status, error, kind), body

    ctx = make_ctx(routed({"https://api.test/info/x": lambda url: html(url, "<html>Just a moment</html>")}))
    result = await rule.apply(ctx, "https://h.test/f/x", rule.match.search("https://h.test/f/x"))
    assert (result.status, result.error_kind) == (Status.ERROR, "server")  # 200 без JSON — не «медиа нет»


async def test_json_without_success_flag():
    rule = Json(match=re.compile(r"h\.test/f/(?P<id>\w+)"), endpoint="https://api.test/info/{id}", url="{file}", success="")
    ctx = make_ctx(routed({"https://api.test/info/x": lambda url: html(url, '{"name":"a.jpg","file":"https://cdn.test/a.jpg"}')}))

    result = await rule.apply(ctx, "https://h.test/f/x", rule.match.search("https://h.test/f/x"))

    assert result.status is Status.OK and result.media[0].url == "https://cdn.test/a.jpg"


# ---- Css / Regex ------------------------------------------------------------------------------

PAGE = """
<html><head><meta property="og:image" content="https://cdn.test/full_o.jpg"></head><body>
<img id="image" src="https://cdn.test/full_o.jpg">
<img src="https://cdn.test/pic_b.jpg"> <img src="https://cdn.test/pic_b.jpg">
<img src="/rel/thumb_b.png"> <img src="https://cdn.test/preview.md.jpg">
<a id="downloadButton" href="https://dl.test/get/abc123/clip.mp4">Download</a>
</body></html>
"""
STUB = 8091  # размер заглушки imgbox вместо удалённого файла
THREE = '<img src="https://i.h.test/a.jpg"><img src="https://i.h.test/b.jpg"><img src="https://i.h.test/c.jpg">'


def page_rule(**overrides) -> Css:
    return Css(match=re.compile(r"h\.test/page"), selector="img[src]", **overrides)


def file_response(url: str, length: int | None, status: int = 200) -> Response:
    return Response(url=url, status=status, content_type="image/jpeg", is_media=True, length=length)


async def apply(rule, page: Response, transport=None, url: str = "https://h.test/page"):
    return await rule.apply(make_ctx(transport or routed({})), url, page, rule.match.search(url))


async def test_css_selects_excludes_and_rewrites_relative_urls():
    rule = page_rule(exclude=re.compile(r"\.md\."), replace=(re.compile(r"_b\."), "_o."))

    result = await apply(rule, html("https://h.test/page", PAGE))

    assert [link.url for link in result.media] == ["https://cdn.test/full_o.jpg", "https://cdn.test/pic_o.jpg", "https://h.test/rel/thumb_o.png"]


async def test_css_attribute_and_limit():
    page = html("https://h.test/page", PAGE)

    button = await apply(Css(match=re.compile(r"h\.test/page"), selector="a#downloadButton", attr="href"), page)
    meta = await apply(Css(match=re.compile(r"h\.test/page"), selector="meta[property='og:image']", attr="content"), page)
    limited = await apply(page_rule(limit=2), page)

    assert button.media[0].url == "https://dl.test/get/abc123/clip.mp4"
    assert meta.media[0].url == "https://cdn.test/full_o.jpg"
    assert len(limited.media) == 2


async def test_css_without_hits_yields_none():
    assert await apply(page_rule(), html("https://h.test/page", "<html><body>nothing here</body></html>")) is None


async def test_css_non_media_hit_is_no_media_not_a_fallthrough():
    """Правило увидело ссылку на контент, но это архив: no_media, а не спуск к общему разбору —
    тот выдаст за фото иконку типа файла из og:image (Mediafire так и делает)."""
    page = '<html><head><meta property="og:image" content="https://static.h.test/images/filetype/zip.jpg"></head><body><a id="downloadButton" href="https://dl.test/get/pack.zip">Download</a></body></html>'
    rule = Css(match=re.compile(r"h\.test/f/"), selector="a#downloadButton", attr="href")
    adapter = RuleAdapter(("h.test",), (rule,))

    result = await adapter.resolve(make_ctx(routed({"https://h.test/f/1": lambda url: html(url, page)})), "https://h.test/f/1")

    assert (result.status, result.media) == (Status.NO_MEDIA, [])


async def test_css_hits_excluded_by_rule_do_not_count_as_content():
    """Все совпадения отсечены как миниатюры — правило ничего не нашло: перебор продолжится."""
    page = html("https://h.test/page", '<img src="https://i.h.test/a.md.jpg"><img src="https://i.h.test/a.th.jpg">')

    assert await apply(page_rule(exclude=re.compile(r"\.(?:md|th)\.")), page) is None


async def test_css_stub_answers_turn_removed_files_into_dead():
    """imgbox: страница жива и перечисляет файлы, а вместо удалённых отдаёт 200 image/jpeg заглушкой
    одного и того же размера. Первый и последний файл проверяются HEAD по заголовкам, тело не качается."""
    transport = routed({
        "https://i.h.test/a.jpg": lambda url: file_response(url, STUB),
        "https://i.h.test/c.jpg": lambda url: file_response(url, STUB),
    })

    result = await apply(page_rule(stub_length=STUB), html("https://h.test/page", THREE), transport)

    assert (result.status, result.error, result.media) == (Status.DEAD, "files removed", [])
    assert [(method, hit) for _, method, hit, _ in transport.requests] == [("HEAD", "https://i.h.test/a.jpg"), ("HEAD", "https://i.h.test/c.jpg")]


async def test_css_stub_links_are_dropped_when_only_some_are_stubs():
    transport = routed({
        "https://i.h.test/a.jpg": lambda url: file_response(url, STUB),
        "https://i.h.test/c.jpg": lambda url: file_response(url, 123_456),
    })

    result = await apply(page_rule(stub_length=STUB), html("https://h.test/page", THREE), transport)

    assert (result.status, [link.url for link in result.media]) == (Status.OK, ["https://i.h.test/b.jpg", "https://i.h.test/c.jpg"])


async def test_css_stub_probe_failure_keeps_the_links():
    """Проверка заглушки вспомогательная: прокси не донёс HEAD — разобранная страница не становится ошибкой."""
    transport = routed({})  # любой запрос — таймаут

    result = await apply(page_rule(stub_length=STUB), html("https://h.test/page", '<img src="https://i.h.test/a.jpg">'), transport)

    assert (result.status, len(result.media), len(transport.requests)) == (Status.OK, 1, 1)


async def test_css_stub_probe_falls_back_to_get_when_head_is_unsupported():
    calls: list[Response] = []

    def handler(proxy, url):  # HEAD → 405 (хост не умеет HEAD), GET → заглушка
        calls.append(file_response(url, None, status=405) if not calls else file_response(url, STUB))
        return calls[-1]

    transport = FakeTransport(handler)

    result = await apply(page_rule(stub_length=STUB), html("https://h.test/page", '<img src="https://i.h.test/a.jpg">'), transport)

    assert (result.status, [method for _, method, _, _ in transport.requests]) == (Status.DEAD, ["HEAD", "GET"])


async def test_regex_extracts_named_groups():
    page = html("https://h.test/page", "var s = \"https://cdn.test/a/pic.jpg\"; // name: pic.jpg\n var t = 'https://cdn.test/v/clip.mp4'; // name: clip.mp4")
    rule = Regex(match=re.compile(r"h\.test/page"), pattern=re.compile(r"(?P<url>https://cdn\.test/[^\s\"']+)[\"']; // name: (?P<name>\S+)"))

    result = await apply(rule, page)

    assert [(link.url, link.file_name) for link in result.media] == [("https://cdn.test/a/pic.jpg", "pic.jpg"), ("https://cdn.test/v/clip.mp4", "clip.mp4")]


# ---- RuleAdapter: порядок и общий хвост -------------------------------------------------------


async def test_page_is_fetched_once_and_shared_by_page_rules():
    transport = routed({"https://h.test/x/1": PAGE})
    adapter = RuleAdapter(
        ("h.test",),
        (
            Css(match=re.compile(r"/nomatch/"), selector="img[src]"),
            Css(match=re.compile(r"/x/"), selector="a#downloadButton", attr="href"),
            Css(match=re.compile(r"/x/"), selector="img[src]"),
        ),
    )

    result = await adapter.resolve(make_ctx(transport), "https://h.test/x/1")

    assert result.media[0].url == "https://dl.test/get/abc123/clip.mp4"  # стоп на первом попадании
    assert len(transport.calls) == 1  # страница качалась один раз


async def test_direct_wins_over_page_rules_without_fetching_the_page():
    transport = routed({"https://dl.test/123.jpg": lambda url: media(url)})
    adapter = RuleAdapter(
        ("h.test",),
        (
            Direct(match=re.compile(r"h\.test/show/(?P<id>\w+)"), url="https://dl.test/{id}.jpg"),
            Css(match=re.compile(r"h\.test/show/"), selector="img[src]"),
        ),
    )

    result = await adapter.resolve(make_ctx(transport), "https://h.test/show/123")

    assert result.media[0].url == "https://dl.test/123.jpg" and len(transport.calls) == 1


async def test_non_200_page_is_a_verdict_not_a_rule_input():
    adapter = RuleAdapter(("h.test",), (Css(match=re.compile(r"h\.test/"), selector="img[src]"),))
    banned = await adapter.resolve(make_ctx(routed({"https://h.test/x": lambda url: html(url, "Forbidden", status=403)})), "https://h.test/x")
    dead = await adapter.resolve(make_ctx(routed({"https://h.test/y": lambda url: html(url, "Not Found", status=404)})), "https://h.test/y")

    assert (banned.status, dead.status, dead.error) == (Status.BANNED, Status.DEAD, "http 404")


async def test_rules_without_hits_fall_back_to_common_page_verdict():
    page = f'<html><body><img src="/local/x.png"> <meta property="og:image" content="https://cdn.test/from-og.jpg"> {"lorem ipsum " * 30}</body></html>'
    adapter = RuleAdapter(("h.test",), (Css(match=re.compile(r"h\.test/"), selector="a#downloadButton", attr="href"),))

    result = await adapter.resolve(make_ctx(routed({"https://h.test/z": page})), "https://h.test/z")

    assert result.status is Status.OK and result.media[0].url == "https://cdn.test/from-og.jpg"


async def test_unmatched_path_is_walked_and_judged_generically():
    transport = routed({"https://h.test/about": lambda url: html(url, "<html><body>" + "lorem ipsum " * 30 + "</body></html>")})
    adapter = RuleAdapter(("h.test",), (Css(match=re.compile(r"h\.test/show/"), selector="img[src]"),))

    result = await adapter.resolve(make_ctx(transport), "https://h.test/about")

    assert result.status is Status.NO_MEDIA and len(transport.calls) == 1


async def test_gone_marker_turns_stub_page_into_dead():
    stub = "<html><head><title>Host</title></head><body><img src='/images/removed.png'></body></html>"
    adapter = RuleAdapter(("h.test",), (Css(match=re.compile(r"h\.test/i/"), selector="img[src]", exclude=re.compile(r"removed")),), gone=re.compile(r"/images/removed\.png"))

    result = await adapter.resolve(make_ctx(routed({"https://h.test/i/abc": stub})), "https://h.test/i/abc")

    assert (result.status, result.error) == (Status.DEAD, "removed")


async def test_custom_rule_receives_match_and_can_decline():
    seen = []

    async def pick(ctx, url, m):
        seen.append(m["id"])
        return None  # «не моё» — перебор продолжается

    async def second(ctx, url, m):
        return ResolveResult(url, Status.OK, media=[MediaLink("https://cdn.test/x.jpg")])

    adapter = RuleAdapter(("h.test",), (Custom(match=re.compile(r"h\.test/(?P<id>\w+)"), resolve=pick), Custom(match=re.compile(r"h\.test/(?P<id>\w+)"), resolve=second)))

    result = await adapter.resolve(make_ctx(routed({})), "https://h.test/abc")

    assert result.status is Status.OK and seen == ["abc"]


# ---- хосты с логикой: Google Drive, Dropbox ---------------------------------------------------
# Через адаптер целиком: проверяются и паттерны адресов из таблицы, а не их копии в тесте.


async def test_dropbox_keeps_access_params_and_switches_to_raw():
    """Оба вида адресов: новый /scl/fi/{id}/имя?rlkey=… (rlkey и st — доступ к файлу) и старый /s/{id}/имя."""
    new = "https://www.dropbox.com/scl/fi/pw84ij6qz3uqz2j8w4h8/Photo.jpg?rlkey=rLk123&st=st456&dl=0"
    new_direct = "https://www.dropbox.com/scl/fi/pw84ij6qz3uqz2j8w4h8/Photo.jpg?rlkey=rLk123&st=st456&raw=1"
    old = "https://www.dropbox.com/s/1a2b3c4d5e6f/clip.mp4?dl=0"
    old_direct = "https://www.dropbox.com/s/1a2b3c4d5e6f/clip.mp4?raw=1"
    transport = routed({
        new_direct: lambda url: media(url, "image/jpeg", 'inline; filename="Photo.jpg"'),
        old_direct: lambda url: media(url, "video/mp4"),
    })

    photo = await DROPBOX.resolve(make_ctx(transport), new)
    clip = await DROPBOX.resolve(make_ctx(transport), old)

    assert (photo.status, photo.media) == (Status.OK, [MediaLink(new_direct, "image/jpeg", "Photo.jpg")])
    assert (clip.status, clip.media) == (Status.OK, [MediaLink(old_direct, "video/mp4", "clip.mp4")])
    assert [(method, hit) for _, method, hit, _ in transport.requests] == [("HEAD", new_direct), ("HEAD", old_direct)]


async def test_gdrive_small_file_is_served_directly():
    uc = "https://drive.google.com/uc?export=download&id=FILE0000000000000000000"
    final = "https://drive.usercontent.google.com/download?id=FILE0000000000000000000&export=download&confirm=t&uuid=u1"
    transport = routed({uc: lambda url: Response(url=url, status=303, content_type="application/binary", location=final), final: lambda url: media(url, "video/mp4", 'attachment; filename="clip.mp4"')})
    url = "https://drive.google.com/file/d/FILE0000000000000000000/view?usp=sharing"

    result = await GDRIVE.resolve(make_ctx(transport), url)

    assert (result.status, result.media) == (Status.OK, [MediaLink(uc, "video/mp4", "clip.mp4")])  # каноническая ссылка, не временная


async def test_gdrive_big_file_goes_through_confirmation_form():
    uc = "https://drive.google.com/uc?export=download&id=FILE0000000000000000000"
    confirm = "https://drive.usercontent.google.com/download?id=FILE0000000000000000000&export=download"
    page = """
    <html><head><title>Big Video (1.5G) - Google Drive</title></head><body>
    <div class="uc-dialog-subcontainer"><div class="uc-name-size"><a href="https://drive.google.com/file/d/FILE0/view">Big Video.mp4 (1.5G)</a></div>
    <form id="download-form" action="https://drive.usercontent.google.com/download" method="get">
      <input type="hidden" name="id" value="FILE0000000000000000000"><input type="hidden" name="export" value="download">
      <input type="hidden" name="confirm" value="t"><input type="hidden" name="uuid" value="u-99"><input type="hidden" name="at" value="AT-x">
    </form></div></body></html>
    """
    transport = routed({
        uc: lambda url: Response(url=url, status=303, content_type="application/binary", location=confirm),
        confirm: page,
    })
    url = "https://drive.google.com/file/d/FILE0000000000000000000/view"

    result = await GDRIVE.resolve(make_ctx(transport), url)

    expected = "https://drive.usercontent.google.com/download?id=FILE0000000000000000000&export=download&confirm=t&uuid=u-99&at=AT-x"
    assert (result.status, result.media) == (Status.OK, [MediaLink(expected, "", "Big Video.mp4")])


def drive_page(*entries: tuple[str, str, str]) -> str:
    """Страница папки Drive с listing в window['_DRIVE_ivd']: не-буквоцифровые байты JSON экранированы как \\xNN."""
    rows = [[file_id, ["FOLDER00000000000000"], name, mime] + [None] * 10 for file_id, name, mime in entries]
    body = json.dumps([rows]).encode("utf-8")
    raw = "".join(chr(byte) if byte < 128 and chr(byte).isalnum() else f"\\x{byte:02x}" for byte in body)
    return f"<html><body><script>window['_DRIVE_ivd'] = '{raw}';</script></body></html>"


async def test_gdrive_folder_lists_media_files_without_visiting_them():
    page = drive_page(("FILEIMAGE0000000000000", "\u0424\u043e\u0442\u043e.png", "image/png"), ("FILEVIDEO0000000000000", "clip.mp4", "video/mp4"))
    transport = routed({"https://drive.google.com/drive/folders/FOLDER00000000000000": lambda url: html(url, page)})

    result = await GDRIVE.resolve(make_ctx(transport), "https://drive.google.com/drive/folders/FOLDER00000000000000?usp=sharing")

    assert [(link.url, link.file_name) for link in result.media] == [
        ("https://drive.google.com/uc?export=download&id=FILEIMAGE0000000000000", "\u0424\u043e\u0442\u043e.png"),
        ("https://drive.google.com/uc?export=download&id=FILEVIDEO0000000000000", "clip.mp4"),
    ]
    assert len(transport.calls) == 1  # один запрос страницы, по файлам не ходили


def test_drive_listing_decodes_embedded_folder_data_and_skips_folders_and_docs():
    # как в странице Drive: JS-строка с \xNN-экранированием, имя файла — байты UTF-8 побайтово; записи длинные
    rest = r",0,null,0,0,0,1663360453814,1663100548000,null,null,710949,null,null,null,null,null,null,1\x5d"
    raw = (
        r"\x5b\x5b\x5b\x22FILEIMAGE0000000000000\x22,\x5b\x22FOLDER00000000000000\x22\x5d,\x22\xd0\xa4\xd0\xbe\xd1\x82\xd0\xbe.png\x22,"
        r"\x22image\/png\x22" + rest + r","
        r"\x5b\x22FOLDER00000000000000\x22,\x5b\x22PARENT00000000000000\x22\x5d,\x22Sub\x22,\x22application\/vnd.google-apps.folder\x22"
        + rest + r","
        r"\x5b\x22DOC0000000000000000000\x22,\x5b\x22FOLDER00000000000000\x22\x5d,\x22Doc\x22,\x22application\/vnd.google-apps.document\x22"
        + rest + r","
        r"\x5b\x22FILEVIDEO0000000000000\x22,\x5b\x22FOLDER00000000000000\x22\x5d,\x22clip.mp4\x22,\x22video\/mp4\x22" + rest + r"\x5d\x5d"
    )
    page = f"<html><body><script>window['_DRIVE_ivd'] = '{raw}';</script></body></html>"

    listing = drive_listing(page)

    assert listing == [
        ("FILEIMAGE0000000000000", "\u0424\u043e\u0442\u043e.png", "image/png"),  # имя с кириллицей раскодировано
        ("FILEVIDEO0000000000000", "clip.mp4", "video/mp4"),
    ]
    assert drive_listing("<html><body>no data</body></html>") == [] and drive_listing("<script>window['_DRIVE_ivd'] = '{oops';</script>") == []


async def test_probe_direct_reports_transport_failure():
    result = await probe_direct(make_ctx(routed({})), "https://h.test/x", "https://dl.test/x.jpg")

    assert (result.status, result.error_kind) == (Status.ERROR, "timeout")
