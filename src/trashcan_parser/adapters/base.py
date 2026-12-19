"""Контракт адаптера хоста."""
from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from ..core.models import ResolveResult
    from ..core.resolver import ResolveContext


class Adapter(Protocol):
    """Адаптер хоста: исходный URL → вердикт с прямыми ссылками на медиа.

    Внутри правила перебираются от дешёвых к дорогим и останавливаются на первом попадании:
    direct-url по ID → regex/css по HTML → редирект-цепочка → Playwright.
    Новый хост = один файл с классом этого контракта + строка в cli.build_registry().
    """

    hosts: tuple[str, ...]

    async def resolve(self, ctx: ResolveContext, url: str) -> ResolveResult: ...
