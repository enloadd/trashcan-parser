"""Реестр адаптеров: свой адаптер для своего хоста, незнакомые — в slap-mode."""
from __future__ import annotations

from conftest import CDN

from trashcan_parser.adapters.registry import Registry
from trashcan_parser.adapters.slap import SlapAdapter
from trashcan_parser.core.models import MediaLink, ResolveResult, Status


class FixedAdapter:
    """Минимальный адаптер по контракту: ничего не скачивает, отдаёт прямую ссылку (так работают правила типа D — direct-url по ID)."""

    hosts = ("127.0.0.1",)

    async def resolve(self, ctx, url):
        return ResolveResult(url, Status.OK, media=[MediaLink(f"{CDN}/by-id/{url.rsplit('/', 1)[-1]}.mp4")])


def test_picks_adapter_by_exact_host_or_subdomain():
    registry = Registry(fallback=SlapAdapter())
    adapter = FixedAdapter()
    registry.add(adapter, "ouo.io")

    assert registry.for_url("https://ouo.io/abc") is adapter
    assert registry.for_url("http://www.ouo.io/abc") is adapter
    assert isinstance(registry.for_url("https://notouo.io/abc"), SlapAdapter)  # суффикс, а не вхождение
    assert isinstance(registry.for_url("https://pixeldrain.com/u/abc"), SlapAdapter)


async def test_registered_adapter_is_used_by_pipeline(site, build):
    registry = Registry(fallback=SlapAdapter())
    registry.add(FixedAdapter(), "127.0.0.1")
    pipeline, sink = build(registry=registry)

    stats = await pipeline.run([f"{site}/anything/goes/here"])

    (record,) = sink.records
    assert record.result.hops == []  # адаптер не делал ни одного запроса
    assert [(item.direct_url, item.media_type) for item in record.items] == [(f"{CDN}/by-id/here.mp4", "video")]
    assert stats.requests == 0 and stats.resolved == 1
