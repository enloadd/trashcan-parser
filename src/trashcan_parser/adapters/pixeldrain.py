"""pixeldrain: файл и список по ID через открытый API — прямая ссылка, тип и имя файла без скачивания.

Правило хоста (D — прямая ссылка по ID): https://pixeldrain.com/api/file/{id}. Тип и имя файла даёт
info-эндпоинт — один дешёвый JSON-запрос, тело файла не трогаем. Скачивание бесплатного файла иногда
закрыто капчей (hotlink): ссылку всё равно отдаём как каноническую — это ограничение хоста.
Каталоги /d/{id} (платная функция) общим разбором страницы: живого примера для проверки нет.
"""
from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING

from yarl import URL

from ..core.media import OTHER, media_type
from ..core.models import KIND_OK, KIND_SERVER, KIND_ERROR, MediaLink, ResolveResult, Response, Status
from ..core.verdict import page_verdict

if TYPE_CHECKING:
    from ..core.resolver import ResolveContext

API = "https://pixeldrain.com/api"
_ID = r"(?P<id>[A-Za-z0-9_]{4,32})"
FILE_PATH = re.compile(rf"^/(?:u/)?{_ID}/?$")  # /u/{id} и голый /{id} — одна и та же страница файла
LIST_PATH = re.compile(rf"^/l/{_ID}/?$")
MAX_LIST_FILES = 500  # в списке бывают тысячи файлов; дальше первого лимита не читаем


class PixeldrainAdapter:
    hosts = ("pixeldrain.com",)

    async def resolve(self, ctx: ResolveContext, url: str) -> ResolveResult:
        path = URL(url).path
        if match := FILE_PATH.match(path):
            return await self._file(ctx, url, match["id"])
        if match := LIST_PATH.match(path):
            return await self._list(ctx, url, match["id"])
        return page_verdict(url, await ctx.walk(url))  # прочие страницы сайта — общим разбором

    async def _file(self, ctx: ResolveContext, url: str, file_id: str) -> ResolveResult:
        resp = await ctx.step(f"{API}/file/{file_id}/info", headers={"Accept": "application/json"})
        data = _data(resp)
        if not isinstance(data, dict):
            return _failed(url, data)
        name, mime = data.get("name") or "", data.get("mime_type") or ""
        if media_type("", mime, name) is OTHER:  # архивы, аудио, документы — не фото/видео
            return ResolveResult(url, Status.NO_MEDIA, final_url=url)
        return ResolveResult(url, Status.OK, final_url=url, media=[MediaLink(f"{API}/file/{file_id}", mime, name or None)])

    async def _list(self, ctx: ResolveContext, url: str, list_id: str) -> ResolveResult:
        resp = await ctx.step(f"{API}/list/{list_id}", headers={"Accept": "application/json"})
        data = _data(resp)
        if not isinstance(data, dict):
            return _failed(url, data)
        media = [
            MediaLink(f"{API}/file/{entry['id']}", entry.get("mime_type") or "", entry.get("name") or None)
            for entry in data.get("files") or []
            if entry.get("id") and media_type("", entry.get("mime_type") or "", entry.get("name") or "") is not OTHER
        ]
        return ResolveResult(url, Status.OK if media else Status.NO_MEDIA, final_url=url, media=media[:MAX_LIST_FILES])


def _data(resp: Response) -> dict | tuple[Status, str, str]:
    """JSON-тело успешного ответа API либо (вердикт, причина, класс сбоя).

    Ответ 200 без JSON — не «медиа нет», а поломка хоста или щит: ERROR, чтобы повторить и не соврать.
    """
    if not resp.ok:
        return Status.ERROR, resp.error or "transport error", resp.error_kind
    data: dict = {}
    if resp.text.lstrip().startswith("{"):
        try:
            parsed = json.loads(resp.text)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            data = parsed
    if resp.status == 200:
        if data.get("success", False):
            return data
        return Status.ERROR, str(data.get("value") or "unexpected response"), KIND_SERVER
    reason = str(data.get("value") or f"http {resp.status}")
    if resp.status in (403, 429) or "captcha" in reason:
        return Status.BANNED, reason, KIND_OK
    if resp.status >= 500:
        return Status.ERROR, reason, KIND_SERVER
    if resp.status >= 400:
        return Status.DEAD, reason, KIND_OK
    return Status.ERROR, f"http {resp.status}", KIND_ERROR


def _failed(url: str, failure: tuple[Status, str, str]) -> ResolveResult:
    return ResolveResult(url, failure[0], final_url=url, error=failure[1], error_kind=failure[2])
