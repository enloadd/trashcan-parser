"""Модели данных конвейера.

dataclass(slots=True) вместо pydantic: объекты плодятся миллионами, валидировать при создании нечего.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Status(StrEnum):
    """Вердикт по исходному URL. DEAD — явный ответ мёртвой страницы, а не таймаут-молчание."""

    OK = "ok"  # прямые ссылки на медиа найдены
    NO_MEDIA = "no_media"  # страница жива, медиа нет
    DEAD = "dead"  # 404/410 или пустая страница
    BANNED = "banned"  # 403/429 — хост отверг прокси
    ERROR = "error"  # сбой транспорта/адаптера, URL остаётся кандидатом на ретрай


#: Класс сбоя — определяет, кто виноват и что будет с прокси.
KIND_OK = "ok"
KIND_TIMEOUT = "timeout"  # не уложились в бюджет времени
KIND_PROXY = "proxy"  # не достучались до прокси или прокси отверг запрос
KIND_CONNECT = "connect"  # соединение оборвалось
KIND_TLS = "tls"
KIND_LOCAL = "local"  # наша сторона: локальные ресурсы, кривой URL, баг адаптера
KIND_ERROR = "error"
KIND_SERVER = "server"  # 5xx от хоста (или прокси): не вина прокси, но URL стоит повторить другим маршрутом

#: Сбои, которые кладутся на счёт прокси.
PROXY_FAULT_KINDS = frozenset({KIND_TIMEOUT, KIND_PROXY, KIND_CONNECT})

#: Причина DEAD у пустой страницы: через прокси она могла опустеть в дороге, движок подтверждает её вторым прокси.
EMPTY_PAGE = "empty page"


@dataclass(slots=True)
class Response:
    """Один HTTP-ответ (один хоп). Тело прочитано не выше лимита; у image/*|video/* не читалось вовсе."""

    url: str
    status: int = 0
    content_type: str = ""
    location: str | None = None
    body: bytes = b""
    truncated: bool = False
    is_media: bool = False
    ttfb_ms: float = 0.0
    total_ms: float = 0.0
    error: str | None = None
    error_kind: str = KIND_OK
    disposition: str | None = None  # Content-Disposition: имя файла, когда в ссылке его нет
    length: int | None = None  # Content-Length, байт

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def mime(self) -> str:
        """Тип без параметров: «text/html; charset=utf-8» → «text/html»."""
        return self.content_type.partition(";")[0].strip()

    @property
    def text(self) -> str:
        _, _, params = self.content_type.partition(";")
        charset = "utf-8"
        for param in params.split(";"):
            name, sep, value = param.partition("=")
            if sep and name.strip().lower() == "charset" and value.strip():
                charset = value.strip().strip("\"'")
                break
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:  # неизвестная кодировка
            return self.body.decode("utf-8", errors="replace")


@dataclass(slots=True)
class Hop:
    url: str
    status: int
    content_type: str
    ms: float
    method: str = "GET"

    def to_dict(self) -> dict[str, Any]:
        return {"method": self.method, "url": self.url, "status": self.status, "content_type": self.content_type, "ms": round(self.ms, 1)}


@dataclass(frozen=True, slots=True)
class MediaLink:
    """Прямая ссылка на медиа. content_type заполнен, если тип известен из ответа (ссылка без расширения);
    file_name — если хост сообщил имя файла, а из самой ссылки его не видно (/api/file/abc123)."""

    url: str
    content_type: str = ""
    file_name: str | None = None


@dataclass(slots=True)
class MediaItem:
    direct_url: str
    media_type: str  # photo | video | gif | other
    file_name: str | None
    tags: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {"direct_url": self.direct_url, "media_type": self.media_type, "file_name": self.file_name, "tags": self.tags}


@dataclass(slots=True)
class Attempt:
    """Одна попытка резолва через один прокси. Попыток несколько, если сбой был по вине прокси."""

    proxy: str | None
    status: str
    error_kind: str
    error: str | None
    hops: int

    def to_dict(self) -> dict[str, Any]:
        return {"proxy": self.proxy, "status": self.status, "error_kind": self.error_kind, "error": self.error, "hops": self.hops}


@dataclass(slots=True)
class ResolveResult:
    url: str
    status: Status
    final_url: str = ""
    media: list[MediaLink] = field(default_factory=list)
    error: str | None = None
    error_kind: str = KIND_OK
    hops: list[Hop] = field(default_factory=list)  # хопы последней попытки
    attempts: list[Attempt] = field(default_factory=list)
    proxy: str | None = None
    elapsed_ms: float = 0.0

    @property
    def requests(self) -> int:
        """HTTP-запросов потрачено на URL суммарно, по всем попыткам."""
        return sum(attempt.hops for attempt in self.attempts) if self.attempts else len(self.hops)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "status": self.status.value,
            "final_url": self.final_url,
            "error": self.error,
            "error_kind": self.error_kind,
            "proxy": self.proxy,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "hops": [hop.to_dict() for hop in self.hops],
            "attempts": [attempt.to_dict() for attempt in self.attempts],
        }


@dataclass(slots=True)
class Record:
    """Строка хранения: исходный URL, вердикт, лог хопов и размеченные медиа-ссылки."""

    result: ResolveResult
    items: list[MediaItem]
    ts: float

    @classmethod
    def create(cls, result: ResolveResult, items: list[MediaItem]) -> Record:
        return cls(result, items, time.time())

    def to_dict(self) -> dict[str, Any]:
        return {**self.result.to_dict(), "ts": self.ts, "media": [item.to_dict() for item in self.items]}
