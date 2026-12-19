"""VCR: реальные ответы записываются в кассету один раз, тесты воспроизводят их без сети.

Кассета — JSON со списком «запрос → ответ» на границе транспорта (то, что возвращает Transport.fetch).
Запись: `trashcan check <url> --record-cassette tests/cassettes/name.json` — через пул прокси, как бой.
Воспроизведение: VcrTransport(None, Cassette.load(path)); запроса нет в кассете — CassetteMiss,
а не тихий поход в сеть. Непроигранные ответы кассеты — тоже ошибка теста: кассета протухла.
"""
from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from .core.models import Response
from .core.transport import Transport
from .proxy.models import Proxy

TEXT_TYPES = ("text/", "application/json", "application/javascript", "application/xml", "application/x-www-form-urlencoded", "image/svg+xml")


class CassetteMiss(Exception):
    """Запроса нет в кассете: адаптер ходит не туда, куда ходил при записи."""


def _body_key(data: Any) -> str | None:
    """Тело запроса каноническим видом — для сопоставления при воспроизведении (порядок полей формы не важен)."""
    if data is None:
        return None
    if isinstance(data, dict):
        return urlencode(sorted(data.items()))
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return str(data)


class Cassette:
    def __init__(self, interactions: list[dict[str, Any]] | None = None, *, recorded_at: float = 0.0) -> None:
        self.recorded_at = recorded_at
        self.interactions: list[dict[str, Any]] = interactions or []
        self._played: set[int] = set()

    @classmethod
    def load(cls, path: str | Path) -> Cassette:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(data["interactions"], recorded_at=data.get("recorded_at", 0.0))

    def save(self, path: str | Path) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps({"recorded_at": self.recorded_at, "interactions": self.interactions}, ensure_ascii=False, indent=1),
            encoding="utf-8",
        )

    def record(self, method: str, url: str, data: Any, resp: Response) -> None:
        """В кассету — только окончательные ответы: сбои транспорта и то, что движок повторит другим
        прокси (403/429/5xx — щиты и лимиты), материалом теста не являются. По одной записи на запрос."""
        key = _body_key(data)
        if not resp.ok or (resp.status >= 400 and resp.status not in (404, 410)):
            return
        if self._index_of(method, url, key) is not None:
            return
        text = resp.text if resp.mime.startswith(TEXT_TYPES) or not resp.mime else None
        response: dict[str, Any] = {
            "status": resp.status,
            "content_type": resp.content_type,
            "location": resp.location,
            "truncated": resp.truncated,
        }
        if resp.disposition is not None:
            response["disposition"] = resp.disposition
        if resp.length is not None:
            response["length"] = resp.length
        if text is not None:
            response["body"] = text
        elif resp.body:
            response["body_b64"] = base64.b64encode(resp.body).decode("ascii")
        self.interactions.append({"request": {"method": method, "url": url, "body": key}, "response": response})

    def replay(self, method: str, url: str, data: Any) -> Response:
        index = self._index_of(method, url, _body_key(data))
        if index is None:
            played = len(self._played)
            raise CassetteMiss(
                f"в кассете нет запроса {method} {url!r}; записано {len(self.interactions)}, "
                f"проиграно {played} — перезаписать кассету (trashcan check ... --record-cassette)"
            )
        self._played.add(index)
        rec = self.interactions[index]["response"]
        body = rec.get("body")
        raw = body.encode("utf-8") if body is not None else base64.b64decode(rec.get("body_b64", ""))
        content_type = rec.get("content_type", "")
        return Response(
            url=url,
            status=rec.get("status", 0),
            content_type=content_type,
            location=rec.get("location"),
            body=raw,
            truncated=rec.get("truncated", False),
            is_media=content_type.startswith(("image/", "video/")),
            disposition=rec.get("disposition"),
            length=rec.get("length"),
            total_ms=1.0,
        )

    def unplayed(self) -> list[dict[str, Any]]:
        return [item for index, item in enumerate(self.interactions) if index not in self._played]

    def _index_of(self, method: str, url: str, body: str | None) -> int | None:
        """Точное совпадение (метод, адрес, тело); иначе тот же адрес с другим телом, если вариант тела в кассете один."""
        same = [
            index
            for index, item in enumerate(self.interactions)
            if item["request"]["method"] == method and item["request"]["url"] == url
        ]
        exact = [index for index in same if self.interactions[index]["request"]["body"] == body]
        single_variant = len({self.interactions[index]["request"]["body"] for index in same}) == 1
        candidates = exact or (same if single_variant else [])
        return next((index for index in candidates if index not in self._played), None)


class VcrTransport:
    """Транспорт с кассетой. inner задан — запись (пропускает через настоящий транспорт и запоминает);
    inner=None — воспроизведение без сети.

    armed: писать ли в кассету. По умолчанию при записи выключено — CLI включает после прогрева пула.
    skip: адреса, которые в кассету не попадают никогда (пробы health-checker ходят и после прогрева).
    """

    def __init__(self, inner: Transport | None, cassette: Cassette, *, armed: bool | None = None, skip: frozenset[str] = frozenset()) -> None:
        self._inner = inner
        self._cassette = cassette
        self.armed = (inner is None) if armed is None else armed
        self._skip = skip

    async def fetch(
        self,
        proxy: Proxy | None,
        url: str,
        *,
        max_bytes: int | None = None,
        timeout_s: float | None = None,
        method: str = "GET",
        data: Any = None,
        headers: dict[str, str] | None = None,
    ) -> Response:
        if self._inner is None:
            return self._cassette.replay(method, url, data)
        resp = await self._inner.fetch(
            proxy, url, max_bytes=max_bytes, timeout_s=timeout_s, method=method, data=data, headers=headers
        )
        if self.armed and url not in self._skip:
            self._cassette.record(method, url, data, resp)
        return resp

    async def drop(self, proxy: Proxy) -> None:
        if self._inner is not None:
            await self._inner.drop(proxy)

    async def close(self) -> None:
        if self._inner is not None:
            await self._inner.close()


def new_cassette() -> Cassette:
    cassette = Cassette()
    cassette.recorded_at = time.time()
    return cassette
