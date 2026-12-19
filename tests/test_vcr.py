"""VCR: запись реальных ответов в кассету и воспроизведение без сети. Промахи и протухшие кассеты — громко."""
from __future__ import annotations

import pytest
from fakes import FakeTransport, always, page

from trashcan_parser.core.models import Response
from trashcan_parser.vcr import Cassette, CassetteMiss, VcrTransport, new_cassette


def info(url: str, name: str = "a.png") -> Response:
    return Response(url=url, status=200, content_type="application/json", body=f'{{"name":"{name}"}}'.encode())


async def test_recording_is_armed_only_when_asked():
    """Прогрев пула идёт до установки armed: пробы health-checker в кассету не попадают."""
    cassette = new_cassette()
    vcr = VcrTransport(FakeTransport(always(page)), cassette)  # запись выключена по умолчанию: сначала идёт прогрев пула
    await vcr.fetch(None, "https://echo.test/ip")  # проба — мимо кассеты
    vcr.armed = True
    await vcr.fetch(None, "https://x.test/page")

    assert [item["request"]["url"] for item in cassette.interactions] == ["https://x.test/page"]
    assert cassette.interactions[0]["response"]["status"] == 200 and "lorem" in cassette.interactions[0]["response"]["body"]


async def test_failed_transport_is_not_recorded():
    cassette = new_cassette()
    failing = always(lambda url: Response(url=url, error="timeout", error_kind="timeout"))
    await VcrTransport(FakeTransport(failing), cassette, armed=True).fetch(None, "https://x.test/a")

    assert cassette.interactions == []  # сбой прокси — не материал тестов


async def test_recorded_once_per_request_even_if_fetched_twice():
    cassette = new_cassette()
    vcr = VcrTransport(FakeTransport(always(info)), cassette, armed=True)
    await vcr.fetch(None, "https://x.test/a")
    await vcr.fetch(None, "https://x.test/a")

    assert len(cassette.interactions) == 1


async def test_roundtrip_through_disk(tmp_path):
    cassette = new_cassette()
    vcr = VcrTransport(FakeTransport(always(info)), cassette, armed=True)
    await vcr.fetch(None, "https://x.test/a")
    await vcr.fetch(None, "https://x.test/b", method="POST", data={"b": "2", "a": "1"})
    path = tmp_path / "tape.json"
    cassette.save(path)

    replay = VcrTransport(None, Cassette.load(path))
    assert (await replay.fetch(None, "https://x.test/a")).status == 200
    resp = await replay.fetch(None, "https://x.test/b", method="POST", data={"a": "1", "b": "2"})  # порядок полей не важен
    assert resp.text == '{"name":"a.png"}'
    with pytest.raises(CassetteMiss):
        await replay.fetch(None, "https://x.test/c")  # в сеть не ходим


async def test_same_url_with_other_body_matches_only_if_single_variant():
    """Токен формы обновляется — точного совпадения по телу нет; берём единственный записанный вариант."""
    tape = Cassette([{"request": {"method": "POST", "url": "https://x.test/go", "body": "t=old"}, "response": {"status": 200, "body": "ok"}}])
    replay = VcrTransport(None, tape)

    assert (await replay.fetch(None, "https://x.test/go", method="POST", data={"t": "new"})).text == "ok"

    two = Cassette(
        [
            {"request": {"method": "POST", "url": "https://x.test/go", "body": "t=1"}, "response": {"status": 200, "body": "one"}},
            {"request": {"method": "POST", "url": "https://x.test/go", "body": "t=2"}, "response": {"status": 200, "body": "two"}},
        ]
    )
    assert (await VcrTransport(None, two).fetch(None, "https://x.test/go", method="POST", data={"t": "2"})).text == "two"


async def test_unplayed_interactions_are_visible_to_the_test():
    tape = Cassette(
        [
            {"request": {"method": "GET", "url": "https://x.test/a", "body": None}, "response": {"status": 200, "body": "a"}},
            {"request": {"method": "GET", "url": "https://x.test/b", "body": None}, "response": {"status": 200, "body": "b"}},
        ]
    )
    replay = VcrTransport(None, tape)
    await replay.fetch(None, "https://x.test/a")

    assert [item["request"]["url"] for item in tape.unplayed()] == ["https://x.test/b"]


async def test_binary_body_survives_as_base64(tmp_path):
    cassette = new_cassette()
    png = Response(url="https://x.test/a.png", status=200, content_type="image/png", body=b"\x89PNG\r\n\x1a\n\x00\xff")
    await VcrTransport(FakeTransport(always(lambda url: png)), cassette, armed=True).fetch(None, "https://x.test/a.png")
    cassette.save(tmp_path / "tape.json")

    resp = await VcrTransport(None, Cassette.load(tmp_path / "tape.json")).fetch(None, "https://x.test/a.png")

    assert resp.body == b"\x89PNG\r\n\x1a\n\x00\xff" and resp.is_media
