"""Rule driver: таблица правил по хостам.

Правило — один способ достать прямые ссылки. Правила хоста записаны от дешёвых к дорогому и
перебираются по порядку; стоп на первом попадании. Правила по странице делят один скачанный ответ —
страница не качается повторно ради следующего правила.

    Direct  прямая ссылка строится из адреса; HEAD-запрос уточняет тип, имя и живость, не качая тело
    Json    запрос к API хоста; поля ответа → ссылки
    Css     страница → CSS-селектор → ссылки (исключение миниатюр, перезапись адреса, проверка заглушки)
    Regex   страница или её JS → regex с именованной группой url
    Custom  нестандартная логика хоста — функцией

Ни одно правило не подошло к пути или не нашло ссылок — общий вердикт по странице (core.verdict).
"""
from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import unquote

from ..core.html import absolutize, parse
from ..core.media import OTHER, file_name_of, media_type, name_from_disposition
from ..core.models import KIND_ERROR, KIND_OK, KIND_SERVER, MediaLink, ResolveResult, Response, Status
from ..core.verdict import page_verdict

if TYPE_CHECKING:
    from ..core.resolver import ResolveContext

Match = re.Match[str]
Apply = Callable[["ResolveContext", str, Match], Awaitable[ResolveResult | None]]


def _ok(url: str, final_url: str, links: list[MediaLink]) -> ResolveResult:
    return ResolveResult(url, Status.OK if links else Status.NO_MEDIA, final_url=final_url, media=links)


def _page_result(url: str, final_url: str, links: list[MediaLink], matched: int) -> ResolveResult | None:
    """Правило нашло контентные ссылки, но все — не медиа (архив, документ): это no_media, а не «не моё».
    Иначе общий разбор страницы выдаст за контент иконку типа файла из og:image. Ничего не нашлось — None."""
    return _ok(url, final_url, links) if links or matched else None


def _api_data(resp: Response, missing: tuple[str, ...], success: str = "success") -> dict | tuple[Status, str, str]:
    """JSON-тело успешного ответа API либо (вердикт, причина, класс сбоя).

    success — поле, которое хост выставляет в true при успехе (пусто — любой JSON с кодом 200 хорош).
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
        if data and data.get(success, True):
            return data
        return Status.ERROR, str(data.get("value") or "unexpected response"), KIND_SERVER
    reason = str(data.get("value") or f"http {resp.status}")
    if resp.status in (403, 429) or "captcha" in reason:
        return Status.BANNED, reason, KIND_OK
    if resp.status >= 500:
        return Status.ERROR, reason, KIND_SERVER
    if resp.status >= 400:
        return Status.DEAD, reason if reason in missing else f"http {resp.status}", KIND_OK
    return Status.ERROR, f"http {resp.status}", KIND_ERROR


def _dig(data: dict, path: str) -> list[dict]:
    """Список объектов по точечному пути («a.b»); пустой путь — сам ответ одним элементом."""
    node: object = data
    for part in filter(None, path.split(".")):
        if isinstance(node, dict):
            node = node.get(part)
        else:
            return []
    if isinstance(node, dict):
        return [node]
    if isinstance(node, list):
        return [item for item in node if isinstance(item, dict)]
    return []


async def probe_direct(ctx: ResolveContext, url: str, direct: str, name: str | None = None) -> ResolveResult:
    """Проверка прямой ссылки без тела файла: HEAD даёт Content-Type, Content-Disposition и живость.

    Хост не умеет HEAD (405/501) — повторяем GET с крошечным лимитом тела. Страница вместо файла
    (Dropbox так отвечает кодом 200 на удалённые ссылки) — dead, а не «медиа нет».
    """
    resp = await ctx.walk(direct, method="HEAD", max_bytes=65_536)
    if not resp.ok:
        return ResolveResult(url, Status.ERROR, final_url=url, error=resp.error, error_kind=resp.error_kind)
    if resp.status in (405, 501):
        resp = await ctx.walk(direct, max_bytes=65_536)
    if not resp.ok:
        return ResolveResult(url, Status.ERROR, final_url=url, error=resp.error, error_kind=resp.error_kind)
    if resp.status != 200:
        return page_verdict(url, resp)
    name = name or name_from_disposition(resp.disposition) or file_name_of(direct)
    if resp.mime in ("text/html", "text/plain"):
        return ResolveResult(url, Status.DEAD, final_url=url, error="direct link serves a page, not a file")
    if media_type(direct, resp.mime, name) is OTHER:
        return ResolveResult(url, Status.NO_MEDIA, final_url=url)
    return ResolveResult(url, Status.OK, final_url=url, media=[MediaLink(direct, resp.mime, name)])


async def _is_stub(ctx: ResolveContext, url: str, length: int) -> bool:
    """Заглушка — по заголовкам (HEAD; хост не умеет HEAD — GET, тело медиа транспорт всё равно не читает).
    Ответа нет — файл считаем живым: проверка не должна превращать разобранную страницу в ошибку."""
    resp = await ctx.step(url, method="HEAD", max_bytes=65_536)
    if resp.ok and resp.status in (405, 501):
        resp = await ctx.step(url, max_bytes=65_536)
    return resp.ok and resp.status == 200 and resp.length == length


async def _drop_stubs(ctx: ResolveContext, links: list[MediaLink], length: int) -> bool:
    """Убирает из links подтверждённые заглушки; True — каждый проверенный файл оказался заглушкой.

    Проверяются первый и последний файл: один-два запроса на страницу, а не по запросу на каждый файл.
    """
    sample = [links[0]] if len(links) == 1 else [links[0], links[-1]]
    stubs = [link for link in sample if await _is_stub(ctx, link.url, length)]
    for link in stubs:
        links.remove(link)
    return len(stubs) == len(sample)


@dataclass(frozen=True, slots=True)
class Direct:
    """Прямая ссылка из адреса страницы. {группы} совпадения подставляются в шаблоны.

    probe: HEAD к прямой ссылке даёт Content-Type, Content-Disposition и живость. Без probe ссылка
    отдаётся на веру — только когда хост гарантирует адрес (не проверяя, не удалён ли файл).
    """

    match: re.Pattern[str]
    url: str
    name: str = ""
    probe: bool = True

    async def apply(self, ctx: ResolveContext, url: str, m: Match) -> ResolveResult | None:
        values = m.groupdict()
        direct = self.url.format(**values)
        name = unquote(self.name.format(**values)) if self.name else None
        if self.probe:
            return await probe_direct(ctx, url, direct, name)
        name = name or file_name_of(direct)
        if media_type(direct, "", name) is OTHER:
            return ResolveResult(url, Status.NO_MEDIA, final_url=url)
        return ResolveResult(url, Status.OK, final_url=url, media=[MediaLink(direct, "", name)])


@dataclass(frozen=True, slots=True)
class Json:
    """API хоста: один запрос, поля ответа → прямые ссылки. items — точечный путь до списка
    (пусто — сам ответ один элемент); url/name/mime — шаблоны из полей элемента."""

    match: re.Pattern[str]
    endpoint: str
    url: str
    items: str = ""
    name: str = "name"
    mime: str = "mime_type"
    missing: tuple[str, ...] = ("not_found",)
    success: str = "success"
    limit: int = 500

    async def apply(self, ctx: ResolveContext, url: str, m: Match) -> ResolveResult | None:
        resp = await ctx.step(self.endpoint.format(**m.groupdict()), headers={"Accept": "application/json"})
        data = _api_data(resp, self.missing, self.success)
        if not isinstance(data, dict):
            return ResolveResult(url, data[0], final_url=url, error=data[1], error_kind=data[2])
        links: list[MediaLink] = []
        seen: set[str] = set()
        for item in _dig(data, self.items):
            link = self.url.format(**item)
            if link in seen:
                continue
            seen.add(link)
            name, mime = str(item.get(self.name) or ""), str(item.get(self.mime) or "")
            if media_type(link, mime, name or None) is OTHER:  # архивы, аудио, документы — не фото/видео
                continue
            links.append(MediaLink(link, mime, name or None))
            if len(links) >= self.limit:
                break
        return _ok(url, url, links)


@dataclass(frozen=True, slots=True)
class Css:
    """Страница → CSS-селектор → ссылки. exclude отсекает миниатюры и варианты размера, replace
    переписывает адрес (миниатюра → оригинал).

    Селектор нашёл ссылки, но все — не медиа: итог no_media (контент страницы — архив или документ),
    а не спуск к общему разбору, который принял бы иконку типа файла за фото.

    stub_length — размер заглушки, которой хост отвечает 200 image/* вместо удалённого файла (imgbox так
    делает: «Thumbnail Temporarily Unavailable»). Первый и последний файл проверяются по заголовкам:
    все проверенные — заглушки → dead (страница перечисляет удалённые файлы), иначе заглушки отбрасываются.
    """

    match: re.Pattern[str]
    selector: str
    attr: str = "src"
    exclude: re.Pattern[str] | None = None
    replace: tuple[re.Pattern[str], str] | None = None
    limit: int = 500
    media_only: bool = True  # хосты файлов отдают и архивы, и документы — оставляем только фото/видео
    stub_length: int | None = None

    async def apply(self, ctx: ResolveContext, url: str, resp: Response, m: Match) -> ResolveResult | None:
        links: list[MediaLink] = []
        seen: set[str] = set()
        for node in parse(resp.text).css(self.selector):
            href = absolutize(node.attributes.get(self.attr) or "", resp.url)
            if self.replace and href:
                href = self.replace[0].sub(self.replace[1], href)
            # дедупликация и исключение — по итоговому адресу: две миниатюры после перезаписи дают один оригинал
            if not href or href in seen or (self.exclude and self.exclude.search(href)):
                continue
            seen.add(href)
            content_type = (node.attributes.get("type") or "").partition(";")[0].strip()
            if self.media_only and media_type(href, content_type) is OTHER:
                continue
            links.append(MediaLink(href, content_type))
            if len(links) >= self.limit:
                break
        if links and self.stub_length and await _drop_stubs(ctx, links, self.stub_length):
            return ResolveResult(url, Status.DEAD, final_url=resp.url, error="files removed")
        return _page_result(url, resp.url, links, len(seen))


@dataclass(frozen=True, slots=True)
class Regex:
    """Страница или её JS → все совпадения regex; именованные группы url и (необязательно) name.

    Совпадения есть, но все — не медиа: no_media, как у Css."""

    match: re.Pattern[str]
    pattern: re.Pattern[str]
    limit: int = 500
    media_only: bool = True

    async def apply(self, ctx: ResolveContext, url: str, resp: Response, m: Match) -> ResolveResult | None:
        links: list[MediaLink] = []
        seen: set[str] = set()
        for found in self.pattern.finditer(resp.text):
            groups = found.groupdict()
            href = absolutize(groups.get("url") or "", resp.url)
            name = groups.get("name") or None
            if not href or href in seen:
                continue
            seen.add(href)
            if self.media_only and media_type(href, "", name) is OTHER:
                continue
            links.append(MediaLink(href, "", name))
            if len(links) >= self.limit:
                break
        return _page_result(url, resp.url, links, len(seen))


@dataclass(frozen=True, slots=True)
class Custom:
    """Логика, которая не укладывается в таблицу: функция получает контекст, URL и совпадение."""

    match: re.Pattern[str]
    resolve: Callable[["ResolveContext", str, Match], Awaitable[ResolveResult]]

    async def apply(self, ctx: ResolveContext, url: str, m: Match) -> ResolveResult | None:
        return await self.resolve(ctx, url, m)


Rule = Direct | Json | Css | Regex | Custom
PAGE_RULES = (Css, Regex)


class RuleAdapter:
    """Адаптер хоста из таблицы правил. Последний шаг всегда общий: вердикт по странице."""

    hosts: tuple[str, ...]

    def __init__(
        self,
        hosts: tuple[str, ...],
        rules: tuple[Rule, ...],
        *,
        gone: re.Pattern[str] | None = None,
        verify: str = "",
    ) -> None:
        self.hosts = hosts
        self._rules = rules
        self._gone = gone  # страница-заглушка удалённого файла отвечает 200 — без маркера она выглядит как «медиа нет»
        self.verify = verify  # чем подтверждено вживую (пусто — правило написано по известной разметке, образца не было)

    @property
    def rules(self) -> tuple[Rule, ...]:
        return self._rules

    async def resolve(self, ctx: ResolveContext, url: str) -> ResolveResult:
        page: Response | None = None
        for rule in self._rules:
            m = rule.match.search(url)
            if m is None:
                continue
            if isinstance(rule, PAGE_RULES):
                page = page or await ctx.walk(url)
                if not page.ok or page.status != 200:
                    return page_verdict(url, page)
                if (result := await rule.apply(ctx, url, page, m)) is not None:
                    return result
            elif (result := await rule.apply(ctx, url, m)) is not None:
                return result
        page = page or await ctx.walk(url)  # ни одно правило не совпало с путём или не нашло ссылок
        if not page.ok or page.status != 200:
            return page_verdict(url, page)
        if self._gone and self._gone.search(page.text):
            return ResolveResult(url, Status.DEAD, final_url=page.url, error="removed")
        return page_verdict(url, page)
