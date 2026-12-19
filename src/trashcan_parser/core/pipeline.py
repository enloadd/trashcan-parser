"""Конвейер: producer → очередь → N воркеров (resolver + marker) → очередь → sink.

Обе очереди ограничены — обратное давление без блокировок. Падение любой стадии всплывает сразу,
а не вешает прогон; сбой одного URL записывается как ERROR и конвейер едет дальше.
"""
from __future__ import annotations

import asyncio
import logging
import random
import time
from collections import Counter
from collections.abc import AsyncIterable, Iterable
from dataclasses import dataclass, field

from yarl import URL

from ..marker.marker import Marker
from ..storage.base import Sink
from .config import KPI, PipelineConfig
from .dedupe import BloomFilter
from .models import KIND_LOCAL, KIND_OK, PROXY_FAULT_KINDS, Record, ResolveResult, Status
from .resolver import Resolver

logger = logging.getLogger("trashcan.pipeline")


@dataclass(slots=True)
class Stats:
    """Счётчики прогона. Латентность хопов — выборка до 10k значений: миллионы хопов в память не лезут."""

    concurrency: int
    sample_size: int = 10_000
    started: float = field(default_factory=time.perf_counter)
    elapsed_s: float = 0.0
    seen: int = 0
    duplicates: int = 0
    invalid: int = 0
    resolved: int = 0
    requests: int = 0
    retries: int = 0  # повторных попыток через другой прокси
    media: int = 0
    statuses: Counter[str] = field(default_factory=Counter)
    error_kinds: Counter[str] = field(default_factory=Counter)
    _hop_samples: list[float] = field(default_factory=list)
    _hops_seen: int = 0

    def finish(self) -> None:
        self.elapsed_s = time.perf_counter() - self.started

    def add_record(self, record: Record) -> None:
        result = record.result
        self.resolved += 1
        self.requests += result.requests
        self.retries += max(0, len(result.attempts) - 1)
        self.media += len(record.items)
        self.statuses[result.status] += 1
        if result.error_kind != KIND_OK:
            self.error_kinds[result.error_kind] += 1
        for hop in result.hops:
            self._sample_hop(hop.ms)

    def _sample_hop(self, ms: float) -> None:
        self._hops_seen += 1
        if len(self._hop_samples) < self.sample_size:
            self._hop_samples.append(ms)
        elif random.randrange(self._hops_seen) < self.sample_size:  # резервуарная выборка
            self._hop_samples[random.randrange(self.sample_size)] = ms

    def latency_ms(self, q: float) -> float:
        if not self._hop_samples:
            return 0.0
        samples = sorted(self._hop_samples)
        return samples[min(len(samples) - 1, int(len(samples) * q))]

    @property
    def url_min(self) -> float:
        return self.resolved / max(self.elapsed_s, 1e-9) * 60

    @property
    def req_min(self) -> float:
        return self.requests / max(self.elapsed_s, 1e-9) * 60

    def summary(self, kpi: KPI, proxies: int) -> str:
        statuses = " ".join(f"{status}={self.statuses[status]}" for status in Status if self.statuses[status])
        errors = " ".join(f"{kind}={count}" for kind, count in self.error_kinds.most_common())
        p50, p95 = self.latency_ms(0.5), self.latency_ms(0.95)
        validate_met = self.req_min >= kpi.validate_req_min
        e2e_met = self.url_min >= kpi.end_to_end_url_min
        lines = [
            f"Обработано {self.resolved} url за {self.elapsed_s:.1f} с через {proxies} горячих прокси: "
            f"{self.url_min:.0f} url/min, {self.req_min:.0f} req/min",
            f"  статусы: {statuses or '-'} | медиа-ссылок: {self.media} | повторов: {self.retries} | "
            f"дубли: {self.duplicates} | невалидных: {self.invalid}",
        ]
        if errors:
            lines.append(f"  ошибки: {errors}")
        if p50:
            lines.append(f"  латентность хопа: p50={p50:.0f}ms p95={p95:.0f}ms")
        if not proxies:  # локальный/прямой прогон ничего не говорит о KPI — вердикт не выдаём
            lines.append(
                f"KPI ≥{kpi.validate_req_min} req/min и ≥{kpi.end_to_end_url_min} url/min: НЕ ЗАМЕРЯЛСЯ (прогон без прокси)"
            )
            return "\n".join(lines)
        lines.append(
            f"KPI validate ≥{kpi.validate_req_min} req/min: {_verdict(validate_met)} ({self.req_min:.0f}; "
            f"норма при {kpi.live_proxies_baseline} живых прокси, в прогоне {proxies})"
        )
        lines.append(f"KPI end-to-end ≥{kpi.end_to_end_url_min} url/min: {_verdict(e2e_met)} ({self.url_min:.0f})")
        if not (validate_met and e2e_met):
            lines.append(f"  разбор: {self.bottleneck()}")
        return "\n".join(lines)

    def bottleneck(self) -> str:
        """Автоподбор причины невыполнения KPI по цифрам прогона (детальный разбор — Фаза 5).

        На коротком прогоне конвейер не успевает выйти на режим (воркеры простаивают, пока
        заполняются очереди), и цифры говорят о разгоне, а не о потолке — честно говорим об этом.
        """
        if self.resolved < SMALL_RUN_URLS:
            return f"выборка мала ({self.resolved} url): конвейер не вышел на режим, KPI мерить на прогоне от {SMALL_RUN_URLS} url"
        total = max(self.resolved, 1)
        proxy_share = sum(self.error_kinds[kind] for kind in PROXY_FAULT_KINDS) / total
        banned_share = self.statuses[Status.BANNED] / total
        if proxy_share >= 0.2:
            return f"упор в прокси: {proxy_share:.0%} резолвов упали по их вине (timeout/proxy/connect)"
        if banned_share >= 0.2:
            return f"упор в rate-limit хоста: {banned_share:.0%} резолвов banned (403/429)"
        p50 = self.latency_ms(0.5)
        if p50:
            ceiling = self.concurrency * 60_000 / p50
            return (
                f"упор в латентность хоста/прокси: p50 хопа {p50:.0f}ms, потолок при concurrency "
                f"{self.concurrency} ≈ {ceiling:.0f} req/min — поднять concurrency или добавить прокси"
            )
        return "разбор невозможен: нет обработанных URL"


SMALL_RUN_URLS = 500  # меньше — прогон короче разгона конвейера, о KPI цифры ничего не говорят


def _verdict(met: bool) -> str:
    return "ВЫПОЛНЕН" if met else "НЕ ВЫПОЛНЕН"


def normalize_url(raw: str) -> str | None:
    """None для пустых строк, комментариев и не-http(s)."""
    try:
        url = URL(raw.strip())
    except ValueError:
        return None
    if url.scheme not in ("http", "https") or not url.host:
        return None
    return str(url)


class Pipeline:
    def __init__(
        self,
        resolver: Resolver,
        marker: Marker,
        sink: Sink,
        *,
        concurrency: int = 64,
        queue_size: int = 2000,
        batch_size: int = 500,
        flush_interval: float = 2.0,
        bloom: BloomFilter | None = None,
        progress_interval: float = 30.0,
    ) -> None:
        self._resolver = resolver
        self._marker = marker
        self._sink = sink
        self._concurrency = concurrency
        self._queue_size = queue_size
        self._batch_size = batch_size
        self._flush_interval = flush_interval
        self._bloom = bloom if bloom is not None else BloomFilter(10_000_000)
        self._progress_interval = progress_interval
        self._stats = Stats(concurrency)
        self._in: asyncio.Queue[str] = asyncio.Queue()
        self._out: asyncio.Queue[Record | None] = asyncio.Queue()  # None — сигнал конца прогона

    @classmethod
    def from_config(cls, resolver: Resolver, marker: Marker, sink: Sink, cfg: PipelineConfig) -> Pipeline:
        return cls(
            resolver,
            marker,
            sink,
            concurrency=cfg.concurrency,
            queue_size=cfg.queue_size,
            batch_size=cfg.batch_size,
            flush_interval=cfg.flush_interval_s,
            bloom=BloomFilter(cfg.bloom_capacity, cfg.bloom_fp_rate),
            progress_interval=cfg.progress_interval_s,
        )

    async def run(self, urls: Iterable[str] | AsyncIterable[str]) -> Stats:
        """Прогоняет источник до конца и возвращает статистику. Bloom фильтр живёт между запусками."""
        self._in = asyncio.Queue(maxsize=self._queue_size)
        self._out = asyncio.Queue(maxsize=self._queue_size)
        self._stats = Stats(self._concurrency)
        producer = asyncio.create_task(self._produce(urls))
        workers = [asyncio.create_task(self._worker()) for _ in range(self._concurrency)]
        sinker = asyncio.create_task(self._sink_loop())
        progress = asyncio.create_task(self._progress())
        try:
            await self._drain_or_fail(producer, workers, sinker)
        finally:
            for task in (producer, sinker, progress, *workers):
                task.cancel()
            await asyncio.gather(producer, sinker, progress, *workers, return_exceptions=True)
        self._stats.finish()
        return self._stats

    async def _drain_or_fail(self, producer, workers, sinker) -> None:
        """Нормальный финал — обе очереди опустошены. Исключение любой стадии всплывает сразу."""
        stages = {producer, sinker, *workers}
        drain = asyncio.create_task(self._drain(workers))
        try:
            while True:
                done, stages = await asyncio.wait(stages | {drain}, return_when=asyncio.FIRST_COMPLETED)
                if drain in done:
                    await drain
                    return
                for task in done:
                    if not task.cancelled() and (exc := task.exception()) is not None:
                        raise exc
        finally:
            drain.cancel()
            await asyncio.gather(drain, return_exceptions=True)

    async def _drain(self, workers) -> None:
        await self._in.join()
        for worker in workers:
            worker.cancel()  # воркеры уже простаивают на get()
        await asyncio.gather(*workers, return_exceptions=True)
        await self._out.put(None)  # конец прогона: sink дожимает неполную пачку, не ждёт таймер
        await self._out.join()

    async def _produce(self, urls: Iterable[str] | AsyncIterable[str]) -> None:
        if isinstance(urls, AsyncIterable):
            async for raw in urls:
                await self._enqueue(raw)
        else:
            for raw in urls:
                await self._enqueue(raw)

    async def _enqueue(self, raw: str) -> None:
        url = normalize_url(raw)
        if url is None:
            self._stats.invalid += 1
            return
        self._stats.seen += 1
        if self._bloom.seen_or_add(url):
            self._stats.duplicates += 1
            return
        await self._in.put(url)

    async def _worker(self) -> None:
        while True:
            url = await self._in.get()
            try:
                record = await self._process(url)
                self._stats.add_record(record)
                await self._out.put(record)
            finally:
                self._in.task_done()

    async def _process(self, url: str) -> Record:
        try:
            result = await self._resolver.resolve(url)
            items = [self._marker.item(link) for link in result.media]
        except Exception as exc:  # NoProxyAvailable или баг — записываем и едем дальше
            logger.warning("воркер не осилил %s: %r", url, exc)
            result = ResolveResult(url, Status.ERROR, error=f"{type(exc).__name__}: {exc}"[:300], error_kind=KIND_LOCAL)
            items = []
        return Record.create(result, items)

    async def _sink_loop(self) -> None:
        batch: list[Record] = []
        while True:
            try:
                record = await asyncio.wait_for(self._out.get(), self._flush_interval if batch else None)
            except TimeoutError:
                await self._write_batch(batch)
                batch = []
                continue
            if record is None:
                self._out.task_done()
                await self._write_batch(batch)
                return
            batch.append(record)
            if len(batch) >= self._batch_size:
                await self._write_batch(batch)
                batch = []

    async def _write_batch(self, batch: list[Record]) -> None:
        if batch:
            await self._sink.write(batch)
            for _ in batch:
                self._out.task_done()

    async def _progress(self) -> None:
        while True:
            await asyncio.sleep(self._progress_interval)
            stats = self._stats
            stats.finish()  # иначе elapsed_s ещё ноль с начала прогона и скорости получаются астрономические
            logger.info(
                "прогресс: обработано %d (%.0f url/min, %.0f req/min), в очереди %d, статусы %s",
                stats.resolved, stats.url_min, stats.req_min, self._in.qsize(), dict(stats.statuses)
            )
