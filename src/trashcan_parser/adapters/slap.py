"""Slap-mode: незнакомый хост. Цепочка редиректов общим движком + разбор страницы (og-теги, regex по всему телу)."""
from __future__ import annotations

from typing import TYPE_CHECKING

from ..core.html import absolutize
from ..core.resolver import REDIRECT_STATUSES
from ..core.verdict import page_verdict

if TYPE_CHECKING:
    from ..core.models import ResolveResult
    from ..core.resolver import ResolveContext


class SlapAdapter:
    hosts: tuple[str, ...] = ()

    async def resolve(self, ctx: ResolveContext, url: str) -> ResolveResult:
        resp = await ctx.walk(url)
        if resp.ok and resp.status in REDIRECT_STATUSES and resp.location:
            # шортнер без своей логики отдал 302 на хост со своим адаптером: движок остановился, не качая страницу цели
            if target := absolutize(resp.location, resp.url):
                if ctx.registry.knows(target):
                    return await ctx.follow(target, source=url)
        return page_verdict(url, resp)
