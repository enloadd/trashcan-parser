"""Приёмочный тест Фазы 0: мок-урл проходит от producer до sink. Плюс явные вердикты и механика конвейера."""
from __future__ import annotations

import asyncio
import json

from conftest import CDN
from fakes import Clock, FakeTransport, failure, hot_pool, media_page, state_of

from trashcan_parser.adapters.registry import Registry
from trashcan_parser.adapters.slap import SlapAdapter
from trashcan_parser.core.config import KPI, PipelineConfig
from trashcan_parser.core.dedupe import BloomFilter
from trashcan_parser.core.models import Status
from trashcan_parser.core.pipeline import Pipeline, Stats
from trashcan_parser.core.resolver import Resolver
from trashcan_parser.marker.marker import Marker
from trashcan_parser.proxy.pool import Pool
from trashcan_parser.storage.memory import MemorySink

URLS = ["gone", "empty", "forbidden", "nomedia"]


async def test_mock_url_flows_from_producer_to_sink(site, build):
    """Цепочка редиректов → slap-mode нашёл медиа → маркировка → запись в sink."""
    pipeline, sink = build()
    stats = await pipeline.run([f"{site}/go"])

    assert (stats.resolved, stats.requests, stats.media) == (1, 2, 3)
    (record,) = sink.records
    result = record.result
    assert result.status is Status.OK
    assert [(hop.status, hop.url) for hop in result.hops] == [(302, f"{site}/go"), (200, f"{site}/page.html")]
    assert result.final_url == f"{site}/page.html"
    # объявленные хостом (og:video) — раньше находок regex по телу
    assert [item.direct_url for item in record.items] == [
        f"{CDN}/clip.mp4?token=1&t=2",
        f"{CDN}/pics/one.jpg",
        f"{CDN}/pics/two.png",
    ]
    assert [(item.media_type, item.file_name, item.tags) for item in record.items] == [
        ("video", "clip.mp4", ["video"]),
        ("photo", "one.jpg", ["photo"]),
        ("photo", "two.png", ["photo"]),
    ]
    stored = json.loads(json.dumps(record.to_dict()))  # запись сериализуется в хранилище как есть
    assert stored["status"] == "ok" and len(stored["hops"]) == 2 and stored["media"][0]["tags"] == ["video"]


async def test_duplicate_urls_are_fetched_once(site, build):
    pipeline, sink = build()
    stats = await pipeline.run([f"{site}/page.html"] * 3)
    await pipeline.run([f"{site}/page.html"])  # Bloom живёт между запусками

    assert len(sink.records) == 1
    assert (stats.seen, stats.duplicates) == (3, 2)


async def test_404_is_explicit_dead(site, build):
    pipeline, sink = build()
    await pipeline.run([f"{site}/gone"])

    assert sink.records[0].result.status is Status.DEAD
    assert sink.records[0].result.error == "http 404"


async def test_empty_page_is_dead_not_silence(site, build):
    pipeline, sink = build()
    await pipeline.run([f"{site}/empty"])

    assert sink.records[0].result.status is Status.DEAD
    assert sink.records[0].result.error == "empty page"


async def test_forbidden_is_banned(site, build):
    pipeline, sink = build()
    await pipeline.run([f"{site}/forbidden"])

    assert sink.records[0].result.status is Status.BANNED


async def test_live_page_without_media_is_no_media(site, build):
    pipeline, sink = build()
    await pipeline.run([f"{site}/nomedia"])

    assert sink.records[0].result.status is Status.NO_MEDIA


async def test_direct_media_short_circuits_chain(site, build):
    """Ответ с Content-Type image/* — сам прямая ссылка: цепочка не идёт дальше, тело не читается."""
    pipeline, sink = build()
    await pipeline.run([f"{site}/to-pic"])

    record = sink.records[0]
    assert record.result.status is Status.OK
    assert record.result.hops[-1].content_type == "image/png"
    assert [(item.direct_url, item.media_type) for item in record.items] == [(f"{site}/pic.png", "photo")]


async def test_redirect_loop_is_error_with_hop_cap(site, build):
    pipeline, sink = build(max_hops=3)
    await pipeline.run([f"{site}/loop"])

    result = sink.records[0].result
    assert result.status is Status.ERROR
    assert len(result.hops) == 4  # 3 перехода + последний запрос
    assert "exceeded 3 hops" in result.error


async def test_body_is_capped(site, build):
    pipeline, sink = build(max_bytes=50_000)
    await pipeline.run([f"{site}/big"])

    assert [item.direct_url for item in sink.records[0].items] == [f"{CDN}/first.jpg"]  # хвост за лимитом не читали


async def test_sink_gets_batches_and_tail_without_waiting_for_timer(site, build):
    pipeline, sink = build(batch_size=2, flush_interval=30.0)
    urls = [f"{site}/{name}" for name in URLS] + [f"{site}/gone?again"]
    stats = await asyncio.wait_for(pipeline.run(urls), timeout=10)

    assert len(sink.records) == 5 and sink.batches == 3  # 2 + 2 + хвост, дожатый сигналом конца прогона
    assert dict(stats.statuses) == {"dead": 3, "banned": 1, "no_media": 1}


async def test_empty_pool_is_recorded_as_error_not_fatal(site, build):
    """Без прокси каждый URL получает явный ERROR (kind=local); конвейер не виснет и не падает."""
    pipeline, sink = build(pool=Pool([], acquire_timeout_s=0.02))
    stats = await asyncio.wait_for(pipeline.run([f"{site}/gone"]), timeout=10)

    (record,) = sink.records
    assert record.result.status is Status.ERROR
    assert (record.result.error_kind, record.result.hops) == ("local", [])
    assert "NoProxyAvailable" in record.result.error
    assert dict(stats.error_kinds) == {"local": 1}


async def test_invalid_and_comment_lines_are_dropped_by_producer(site, build):
    pipeline, sink = build()
    stats = await pipeline.run(["", "  # comment", "ftp://x/y", "notaurl", f"{site}/gone"])

    assert (stats.invalid, stats.seen) == (4, 1)
    assert len(sink.records) == 1


async def test_sink_failure_surfaces_instead_of_hanging(site, build):
    class BrokenSink:
        async def write(self, records):
            raise OSError("disk full")

        async def close(self):
            return None

    pipeline, _ = build(sink=BrokenSink())
    try:
        await asyncio.wait_for(pipeline.run([f"{site}/gone"]), timeout=10)
    except OSError as exc:
        assert str(exc) == "disk full"
    else:
        raise AssertionError("ожидали проброс ошибки sink")


async def test_many_urls_run_concurrently(site, build):
    pipeline, sink = build(concurrency=16)
    stats = await pipeline.run([f"{site}/gone?i={i}" for i in range(100)])
    assert stats.resolved == 100 and len(sink.records) == 100
    assert dict(stats.statuses) == {"dead": 100}


async def test_pipeline_built_from_config_runs(site, build):
    """Путь CLI: конвейер из PipelineConfig должен работать (ловит опечатки в именах полей конфига)."""
    config = PipelineConfig(concurrency=3, queue_size=50, batch_size=2, bloom_capacity=100, bloom_fp_rate=0.01)
    pipeline, sink = build(config=config)
    stats = await pipeline.run([f"{site}/go", f"{site}/go", f"{site}/gone"])

    assert stats.resolved == 2 and stats.concurrency == 3 and stats.duplicates == 1
    assert {record.result.url.rsplit("/", 1)[-1]: record.result.status for record in sink.records} == {
        "go": Status.OK, "gone": Status.DEAD,
    }


async def test_pipeline_finishes_when_a_hot_proxy_dies_midrun():
    """Горячий прокси умирает посреди прогона: сбои повторяются через второй прокси, ни один URL не потерян,
    а мёртвый перестаёт получать запросы после первых же сбоев (свичтер его обходит, серия довыбивает или TTL)."""
    clock = Clock()
    pool = hot_pool(1, 2, clock=clock)
    calls = {"p1": 0}

    def handler(proxy, url):
        clock.advance(4.0)  # пауза после сбоя (3 с) успевает пройти к следующему запросу
        if proxy.fp == "p1":
            calls["p1"] += 1
            if calls["p1"] > 5:
                return failure(url, "connect")  # p1 умер после пяти ответов
            return media_page(url, "one.jpg")
        return media_page(url, "two.jpg")

    resolver = Resolver(FakeTransport(handler), Registry(SlapAdapter()), pool)
    sink = MemorySink()
    pipeline = Pipeline(resolver, Marker(), sink, concurrency=4, batch_size=50, flush_interval=0.05, bloom=BloomFilter(1000))
    stats = await asyncio.wait_for(pipeline.run([f"http://target.test/{i}" for i in range(40)]), timeout=10)

    assert stats.resolved == 40 and {record.result.status for record in sink.records} == {Status.OK}
    assert 7 <= calls["p1"] <= 8  # пять ответов + не больше трёх сбоев: дальше запросов не получает
    assert stats.retries == calls["p1"] - 5  # каждый сбой повторён через другой прокси
    dead = state_of(pool, 1)
    assert dead.fail == calls["p1"] - 5 and (dead.hot is False or dead.fail_streak >= 2)


def test_kpi_verdict_is_not_claimed_without_proxies():
    """Локальный прогон без прокси не доказывает KPI — отчёт обязан это сказать, а не печатать «ВЫПОЛНЕН»."""
    stats = Stats(concurrency=4)
    stats.resolved, stats.requests, stats.elapsed_s = 10, 20, 0.1

    text = stats.summary(KPI(), proxies=0)

    assert "НЕ ЗАМЕРЯЛСЯ" in text and "ВЫПОЛНЕН" not in text


def test_kpi_miss_comes_with_bottleneck_breakdown():
    stats = Stats(concurrency=4)
    stats.resolved, stats.requests, stats.elapsed_s = 1000, 2000, 6000.0  # 10 url/min, 20 req/min — вышли на режим
    stats.statuses[Status.BANNED] = 500

    text = stats.summary(KPI(), proxies=20)

    assert text.count("НЕ ВЫПОЛНЕН") == 2 and "разбор: упор в rate-limit хоста: 50%" in text


def test_kpi_miss_on_a_short_run_blames_the_sample_not_a_bottleneck():
    """40 url за 26 с — это разгон конвейера, а не потолок: отчёт не должен объявлять «упор в латентность»."""
    stats = Stats(concurrency=64)
    stats.resolved, stats.requests, stats.elapsed_s = 40, 60, 26.0
    stats._hop_samples.append(1257.0)

    text = stats.summary(KPI(), proxies=84)

    assert "разбор: выборка мала (40 url)" in text and "упор в" not in text
