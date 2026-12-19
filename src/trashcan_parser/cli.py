"""CLI: trashcan run | check | proxies."""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from collections import Counter
from collections.abc import Iterator
from itertools import islice
from pathlib import Path

from trashcan_parser.adapters.hosts import HOSTS
from trashcan_parser.adapters.registry import Registry
from trashcan_parser.adapters.slap import SlapAdapter
from trashcan_parser.core.config import Settings
from trashcan_parser.core.loop import hush_windows_connection_resets, install_best_event_loop
from trashcan_parser.core.pipeline import Pipeline
from trashcan_parser.core.resolver import Resolver
from trashcan_parser.core.transport import Transport
from trashcan_parser.marker.marker import Marker
from trashcan_parser.proxy.base import ProxyProvider
from trashcan_parser.proxy.pool import DirectPool
from trashcan_parser.proxy.service import ProxyService
from trashcan_parser.proxy.sqlite_source import load_working
from trashcan_parser.storage import build_sink
from trashcan_parser.vcr import VcrTransport, new_cassette

logger = logging.getLogger("trashcan")


def build_registry() -> Registry:
    """Хосты — из таблицы правил (adapters/hosts.py). Незнакомый хост — slap-mode."""
    registry = Registry(fallback=SlapAdapter())
    for adapter in HOSTS:
        registry.add(adapter, *adapter.hosts)
    return registry


def make_resolver(settings: Settings, transport: Transport, pool: ProxyProvider, *, max_attempts: int) -> Resolver:
    return Resolver(
        transport,
        build_registry(),
        pool,
        max_hops=settings.resolve.max_hops,
        max_bytes=settings.http.max_body_bytes,
        max_attempts=max_attempts,
    )


async def start_proxy_pool(settings: Settings, transport: Transport, *, direct: bool) -> tuple[ProxyProvider, ProxyService | None]:
    """Прокси — только «рабочие» из БД harvester и только после нашей же пробы (горячий слайс).

    Без прокси (direct) работать можно только явным флагом: это светит IP машины.
    """
    if direct:
        logger.warning("--direct: запросы идут с этого IP, прокси не используются")
        return DirectPool(), None
    service = ProxyService(settings, transport)
    if not await service.start():
        await service.stop()
        raise SystemExit(
            "после прогрева нет ни одного горячего прокси: ни один не прошёл пробу. "
            "Проверьте proxy.probe_urls и доступность сети, либо запустите позже."
        )
    return service.pool, service


def read_urls(sources: list[str]) -> Iterator[str]:
    """Файлы (или '-' для stdin), по строке на URL; пустые строки и '#' отсеет конвейер."""
    for source in sources:
        stream = sys.stdin if source == "-" else open(source, encoding="utf-8")
        try:
            yield from stream
        finally:
            if stream is not sys.stdin:
                stream.close()


async def cmd_run(settings: Settings, args: argparse.Namespace) -> int:
    hush_windows_connection_resets()
    if args.out:
        settings.storage.path = args.out
    sink = build_sink(settings.storage)
    transport = Transport(settings.http)
    service = None
    try:
        pool, service = await start_proxy_pool(settings, transport, direct=args.direct)
        resolver = make_resolver(settings, transport, pool, max_attempts=1 if args.direct else settings.resolve.max_attempts)
        sources = read_urls(args.sources)
        if args.limit:
            sources = islice(sources, args.limit)
        stats = await Pipeline.from_config(resolver, Marker(), sink, settings.pipeline).run(sources)
    finally:
        if service is not None:
            await service.stop()
        await transport.close()
        await sink.close()
    print(stats.summary(settings.kpi, proxies=pool.hot_count()))
    if service is not None:
        print(service.describe())
    return 0


async def cmd_check(settings: Settings, args: argparse.Namespace) -> int:
    hush_windows_connection_resets()
    logging.getLogger("trashcan.resolver").setLevel(logging.DEBUG)  # лог хопов
    transport = Transport(settings.http)
    # Кассета VCR: ответы этого запуска лягут в файл, тесты будут воспроизводить их без сети.
    cassette = new_cassette() if args.record_cassette else None
    http = VcrTransport(transport, cassette, skip=frozenset(settings.proxy.probe_urls)) if cassette is not None else transport
    service = None
    try:
        pool, service = await start_proxy_pool(settings, http, direct=args.direct)
        if isinstance(http, VcrTransport):
            http.armed = True  # прогрев пула закончен: дальше в кассету идут только запросы резолва
        resolver = make_resolver(settings, http, pool, max_attempts=1 if args.direct else settings.resolve.max_attempts)
        for url in args.urls:
            result = await resolver.resolve(url)
            detail = f" ({result.error})" if result.error else ""
            print(f"{url}\n  → {result.status.value} за {result.elapsed_ms:.0f}ms, попыток {len(result.attempts)}, прокси {result.proxy or 'direct'}{detail}")
            for attempt in result.attempts:
                print(f"    попытка: {attempt.proxy or 'direct'} → {attempt.status} [{attempt.error_kind}] {attempt.error or ''}")
            for hop in result.hops:
                print(f"    {hop.method:>4} {hop.status or '---':>3} {hop.content_type or '-':<24} {hop.ms:>7.0f}ms {hop.url}")
            for link in result.media:
                print(f"    media {link.url}")
    finally:
        if service is not None:
            await service.stop()
        await transport.close()
        if cassette is not None:
            if cassette.interactions:
                cassette.save(args.record_cassette)
                print(f"кассета: {len(cassette.interactions)} ответов → {args.record_cassette}")
            else:
                print("кассета не записана: ни одного успешного ответа")
    return 0


def cmd_proxies(settings: Settings) -> int:
    cfg = settings.proxy
    proxies = load_working(cfg.db_path, cfg.statuses, cfg.types)
    by_type = Counter(proxy.type for proxy in proxies)
    print(f"прокси со статусом {', '.join(cfg.statuses)} в {cfg.db_path}: {len(proxies)}")
    for kind, count in sorted(by_type.items()):
        print(f"  {kind:7} {count}")
    fastest = sorted((proxy for proxy in proxies if proxy.latency_ms is not None), key=lambda proxy: proxy.latency_ms)[:5]
    for proxy in fastest:
        print(f"  {proxy.endpoint:24} {proxy.type:7} {proxy.latency_ms:6.0f}ms {proxy.country or '-'}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    # Общие флаги доступны и до, и после подкоманды.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-c", "--config", help="путь к config.toml (по умолчанию $TRASHCAN_CONFIG или ./config.toml)")
    common.add_argument("--log-level", default="INFO")

    parser = argparse.ArgumentParser(
        prog="trashcan", description="Массовый резолвер контентных линков в прямые ссылки на медиа", parents=[common]
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="прогнать URL из файлов/stdin через конвейер", parents=[common])
    run.add_argument("sources", nargs="+", help="файлы с URL, по одному на строку; '-' — stdin")
    run.add_argument("--limit", type=int, help="взять только первые N строк")
    run.add_argument("--direct", action="store_true", help="без прокси (только локальные тесты)")
    run.add_argument("--out", type=Path, help="куда писать результат (kind=jsonl)")

    check = sub.add_parser("check", help="резолв отдельных URL с логом хопов", parents=[common])
    check.add_argument("urls", nargs="+")
    check.add_argument("--direct", action="store_true", help="без прокси (только локальные тесты)")
    check.add_argument("--record-cassette", type=Path, metavar="FILE.json", help="записать ответы в кассету VCR (материал для тестов)")

    sub.add_parser("proxies", help="что загрузилось из БД harvester по статусу «рабочие»", parents=[common])
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper()),
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    settings = Settings.load(args.config)
    logger.debug("event loop: %s", install_best_event_loop())
    if args.command == "run":
        return asyncio.run(cmd_run(settings, args))
    if args.command == "check":
        return asyncio.run(cmd_check(settings, args))
    return cmd_proxies(settings)
