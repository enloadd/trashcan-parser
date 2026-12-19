"""Конфиг: config.toml, поверх — переменные окружения TRASHCAN__СЕКЦИЯ__ПОЛЕ."""
from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, EnvSettingsSource, SettingsConfigDict

CONFIG_ENV = "TRASHCAN_CONFIG"
DEFAULT_CONFIG = Path("config.toml")

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/143.0.0.0 Safari/537.36"
)


class HttpConfig(BaseModel):
    user_agent: str = DEFAULT_USER_AGENT
    timeout_total_s: float = 25.0  # жёсткий потолок на хоп, включая чтение тела
    timeout_connect_s: float = 8.0  # TCP + TLS + рукопожатие прокси
    timeout_read_s: float = 10.0  # пауза между порциями данных
    max_body_bytes: int = 2_000_000  # сверх — обрезаем: медиа-ссылки живут в начале страницы
    verify_ssl: bool = True
    per_proxy_connections: int = 8


class ResolveConfig(BaseModel):
    max_hops: int = Field(default=10, ge=0)


class ProxyConfig(BaseModel):
    db_path: Path
    statuses: tuple[str, ...] = ("working",)  # «рабочие» в терминах harvester
    types: tuple[str, ...] = ("http", "https", "socks4", "socks5")
    acquire_timeout_s: float = 30.0  # сколько ждать свободный прокси, когда все в cooldown
    failure_cooldown_s: float = 60.0  # после max_fail_streak сбоев по вине прокси
    ban_cooldown_s: float = 300.0  # после 403/429
    max_fail_streak: int = Field(default=3, ge=1)
    max_in_flight: int = Field(default=8, ge=1)  # одновременных запросов через один прокси


class PipelineConfig(BaseModel):
    concurrency: int = Field(default=64, ge=1)
    queue_size: int = Field(default=2000, ge=1)
    batch_size: int = Field(default=500, ge=1)
    flush_interval_s: float = 2.0
    bloom_capacity: int = 10_000_000
    bloom_fp_rate: float = 0.001
    progress_interval_s: float = 30.0


class StorageConfig(BaseModel):
    kind: Literal["memory", "jsonl"] = "jsonl"
    path: Path = Path("data/out.jsonl")


class KPI(BaseModel):
    """Цели производительности на одну ноду. Меряются в каждом прогоне; невыполнение объясняется в отчёте."""

    validate_req_min: int = 800  # резолв страниц при live_proxies_baseline живых прокси
    end_to_end_url_min: int = 400  # скрейп + маркировка
    live_proxies_baseline: int = 20


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TRASHCAN__", env_nested_delimiter="__")

    http: HttpConfig = HttpConfig()
    resolve: ResolveConfig = ResolveConfig()
    proxy: ProxyConfig
    pipeline: PipelineConfig = PipelineConfig()
    storage: StorageConfig = StorageConfig()
    kpi: KPI = KPI()

    @classmethod
    def load(cls, path: Path | str | None = None) -> Settings:
        """Файл: аргумент → $TRASHCAN_CONFIG → ./config.toml. Окружение перекрывает файл."""
        file = Path(path or os.environ.get(CONFIG_ENV) or DEFAULT_CONFIG)
        if file.is_file():
            data = _read_toml(file)
        elif path is None and not os.environ.get(CONFIG_ENV):
            data = {}
        else:
            raise FileNotFoundError(f"конфиг не найден: {file}")
        return cls.model_validate(_merge(data, EnvSettingsSource(cls)()))


def _read_toml(file: Path) -> dict[str, Any]:
    with file.open("rb") as fh:
        return tomllib.load(fh)


def _merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out
