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

from trashcan_parser.adapters.registry import Registry
from trashcan_parser.adapters.slap import SlapAdapter
from trashcan_parser.core.config import Settings
from trashcan_parser.core.loop import hush_windows_connection_resets, install_best_event_loop
from trashcan_parser.core.pipeline import Pipeline
from trashcan_parser.core.resolver import Resolver
from trashcan_parser.core.transport import Transport
from trashcan_parser.marker.marker import Marker
from trashcan_parser.proxy.base import ProxyProvider
from trashcan_parser.proxy.local_pool import DirectPool, LocalPool
from trashcan_parser.proxy.sqlite_source import load_working
from trashcan_parser.storage import build_sink

logger = logging.getLogger("trashcan")


def build_registry() -> Registry:
    """Хостовые адаптеры регистрируются здесь (Фаза 2: ouo.io, pixeldrain). Незнакомый хост — slap-mode."""
    return Registry(fallback=SlapAdapter())


def make_resolver(settings: Settings, pool: ProxyProvider) -> tuple[Resolver, Transport]:
    transport = Transport(settings.http)
    resolver = Resolver(
        transport, build_registry(), pool, max_hops=settings.resolve.max_hops, max_bytes=settings.http.max_body_bytes
    )
    return resolver, transport


async def make_pool(settings: Settings, direct: bool) -> ProxyProvider:
    """Прокси — только со статусом «рабочие» из БД harvester. Без них прогон не стартует: прямой режим только явным --direct."""
    cfg = settings.proxy
    if direct:
        logger.warning("--direct: запросы идут с этого IP, прокси не используются")
        return DirectPool()
    proxies = await asyncio.to_thread(load_working, cfg.db_path, cfg.statuses, cfg.types)
    if not proxies:
        raise SystemExit(f"в {cfg.db_path} нет прокси со статусом {', '.join(cfg.statuses)} — прогон отменён")
    by_type = ", ".join(f"{kind} {count}" for kind, count in sorted(Counter(p.type for p in proxies).items()))
    logger.info("прокси из БД: %d (%s)", len(proxies), by_type)
    return LocalPool(
        proxies,
        acquire_timeout_s=cfg.acquire_timeout_s,
        failure_cooldown_s=cfg.failure_cooldown_s,
        ban_cooldown_s=cfg.ban_cooldown_s,
        max_fail_streak=cfg.max_fail_streak,
        max_in_flight=cfg.max_in_flight,
    )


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
    try:
        pool = await make_pool(settings, args.direct)
        resolver, transport = make_resolver(settings, pool)
        try:
            sources = read_urls(args.sources)
            if args.limit:
                sources = islice(sources, args.limit)
            stats = await Pipeline.from_config(resolver, Marker(), sink, settings.pipeline).run(sources)
        finally:
            await transport.close()
    finally:
        await sink.close()
    print(stats.summary(settings.kpi, proxies=len(pool)))
    return 0


async def cmd_check(settings: Settings, args: argparse.Namespace) -> int:
    hush_windows_connection_resets()
    logging.getLogger("trashcan.resolver").setLevel(logging.DEBUG)  # лог хопов
    pool = await make_pool(settings, args.direct)
    resolver, transport = make_resolver(settings, pool)
    try:
        for url in args.urls:
            result = await resolver.resolve(url)
            detail = f" ({result.error})" if result.error else ""
            print(f"{url}\n  → {result.status.value} за {result.elapsed_ms:.0f}ms, прокси {result.proxy or 'direct'}{detail}")
            for hop in result.hops:
                print(f"    hop {hop.status or '---':>3} {hop.content_type or '-':<24} {hop.ms:>7.0f}ms {hop.url}")
            for link in result.media:
                print(f"    media {link.url}")
    finally:
        await transport.close()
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
