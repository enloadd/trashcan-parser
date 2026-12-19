"""Прокси из БД harvester и его runtime-метрики."""
from __future__ import annotations

import statistics
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import quote

#: Схема URL для транспорта по типу из БД — так же, как их проверял harvester:
#: https-тип — это HTTP-прокси с поддержкой CONNECT (а не TLS до прокси), socks5 — с DNS на стороне прокси.
SCHEMES = {"http": "http", "https": "http", "socks4": "socks4", "socks5": "socks5"}
#: Где резолвится DNS у socks-прокси. socks4 — локально: живым прогоном эти прокси не говорят SOCKS4a
#: (0/8 с удалённым DNS против 4/8 с локальным), а harvester валидировал их схемой socks4://.
REMOTE_DNS = {"socks4": False, "socks5": True}


@dataclass(frozen=True, slots=True)
class Proxy:
    fp: str
    ip: str
    port: int
    type: str
    user: str | None = None
    password: str | None = None
    country: str | None = None
    latency_ms: float | None = None  # замер harvester на момент загрузки
    source: str = ""

    @property
    def scheme(self) -> str:
        return SCHEMES[self.type]

    @property
    def remote_dns(self) -> bool:
        return REMOTE_DNS.get(self.type, False)

    @property
    def endpoint(self) -> str:
        return f"{self.ip}:{self.port}"

    @property
    def url(self) -> str:
        auth = ""
        if self.user:
            auth = f"{quote(self.user, safe='')}:{quote(self.password or '', safe='')}@"
        host = f"[{self.ip}]" if ":" in self.ip else self.ip
        return f"{self.scheme}://{auth}{host}:{self.port}"


@dataclass(slots=True)
class ProxyState:
    """Метрики прокси в пуле. Набор полей финального Redis-пула (Фаза 1 переносит их туда)."""

    proxy: Proxy
    in_flight: int = 0
    ok: int = 0
    fail: int = 0
    ban: int = 0
    fail_streak: int = 0
    latency_p50: float = 0.0
    last_check: float = 0.0
    cooldown_until: float = 0.0
    _latencies: deque[float] = field(default_factory=lambda: deque(maxlen=50))

    @property
    def error_rate(self) -> float:
        total = self.ok + self.fail + self.ban
        return (self.fail + self.ban) / total if total else 0.0

    def add_latency(self, ms: float) -> None:
        self._latencies.append(ms)
        self.latency_p50 = statistics.median(self._latencies)
