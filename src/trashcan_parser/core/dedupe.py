"""Bloom-фильтр дедупа URL: миллионы адресов в ~18 МБ вместо множества строк.

Ложных пропусков нет. Ложное срабатывание (≈ fp_rate при заполнении до capacity) означает,
что новый URL будет пропущен; сверх capacity доля ложных растёт — фильтр нужно пересоздавать.
"""
from __future__ import annotations

import math
from hashlib import blake2b


class BloomFilter:
    def __init__(self, capacity: int, fp_rate: float = 0.001) -> None:
        bits = -capacity * math.log(fp_rate) / (math.log(2) ** 2)
        self._size = max(64, math.ceil(bits / 8) * 8)  # кратно байту, без округления вверх до степени двойки
        self._probes = max(1, round(self._size / capacity * math.log(2)))
        self._bits = bytearray(self._size // 8)

    @property
    def size_bytes(self) -> int:
        return len(self._bits)

    def _positions(self, item: str) -> list[int]:
        digest = blake2b(item.encode(), digest_size=16).digest()
        first = int.from_bytes(digest[:8], "big")
        step = int.from_bytes(digest[8:], "big") | 1  # нечётный шаг: пробы не вырождаются в короткий цикл
        return [(first + i * step) % self._size for i in range(self._probes)]

    def __contains__(self, item: str) -> bool:
        return all(self._bits[pos >> 3] & (1 << (pos & 7)) for pos in self._positions(item))

    def seen_or_add(self, item: str) -> bool:
        """True — уже встречался (возможно, ложно); False — новый, теперь отмечен."""
        fresh = False
        for pos in self._positions(item):
            byte, bit = pos >> 3, 1 << (pos & 7)
            if not self._bits[byte] & bit:
                self._bits[byte] |= bit
                fresh = True
        return not fresh
