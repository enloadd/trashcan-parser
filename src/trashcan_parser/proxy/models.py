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
    """Метрики прокси в пуле — тот же набор уходит в Redis (redis_mirror).

    Все времена — epoch (time.time): они уходят на другие ноды, у каждой из которых свой monotonic-цикл.
    """

    proxy: Proxy
    hot: bool = False  # проверен нашей пробой и не выбит: только такие уходят в работу
    removed: bool = False  # пропал из БД как «рабочий»: в работу не отдаём, ждём завершения in-flight
    https_ok: bool | None = None  # None — способность к HTTPS не проверена
    in_flight: int = 0
    ok: int = 0  # ответы доставлены (2xx/3xx)
    ban: int = 0
    fail: int = 0  # сбои по вине прокси: timeout / proxy / connect
    http_4xx: int = 0
    http_5xx: int = 0
    total: int = 0
    fail_streak: int = 0
    probe_fail_streak: int = 0
    latency_p50: float = 0.0
    last_check: float = 0.0  # последнее подтверждение живости (проба или успешный ответ)
    last_ok_at: float = 0.0  # последний успешный ответ на боевой запрос
    cooldown_until: float = 0.0
    next_probe_at: float = 0.0
    window_size: int = field(default=20, repr=False)
    _latencies: deque[float] = field(default_factory=lambda: deque(maxlen=50), repr=False)
    _window: deque[bool] = field(init=False, repr=False)  # последние исходы: True — сбой по вине прокси

    def __post_init__(self) -> None:
        self._window = deque(maxlen=self.window_size)

    @property
    def error_rate(self) -> float:
        """Доля сбоев по вине прокси в последних исходах — реагирует на деградацию, а не на всю историю."""
        return sum(self._window) / len(self._window) if self._window else 0.0

    def add_latency(self, ms: float) -> None:
        self._latencies.append(ms)
        self.latency_p50 = statistics.median(self._latencies)

    def metrics(self) -> dict[str, object]:
        return {
            "ip": self.proxy.ip,
            "port": self.proxy.port,
            "type": self.proxy.type,
            "hot": self.hot,
            "https_ok": self.https_ok,
            "in_flight": self.in_flight,
            "latency_p50": round(self.latency_p50, 1),
            "error_rate": round(self.error_rate, 3),
            "fail_streak": self.fail_streak,
            "last_check": self.last_check,
            "cooldown_until": self.cooldown_until,
            "ok": self.ok,
            "fail": self.fail,
            "ban": self.ban,
            "http_4xx": self.http_4xx,
            "http_5xx": self.http_5xx,
        }
