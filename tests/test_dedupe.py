"""Bloom-фильтр дедупа."""
from __future__ import annotations

import random

from trashcan_parser.core.dedupe import BloomFilter


def test_seen_items_are_always_recognized():
    bloom = BloomFilter(capacity=1000)
    urls = [f"https://x/{i}" for i in range(1000)]
    assert [bloom.seen_or_add(url) for url in urls] == [False] * 1000  # все новые
    assert all(bloom.seen_or_add(url) for url in urls)  # ни одного пропуска


def test_false_positive_rate_is_within_spec():
    random.seed(7)
    known = {f"https://x/{random.random()}" for _ in range(20_000)}
    bloom = BloomFilter(capacity=20_000, fp_rate=0.001)
    for url in known:
        bloom.seen_or_add(url)
    unseen = [f"https://y/{random.random()}" for _ in range(50_000)]
    false_positives = sum(url in bloom for url in unseen)  # только проверяем, не добавляем
    assert false_positives / len(unseen) < 0.003


def test_memory_is_far_below_a_set():
    bloom = BloomFilter(capacity=10_000_000, fp_rate=0.001)
    assert bloom.size_bytes < 20 * 1024 * 1024  # ~18 МБ на 10 млн URL
