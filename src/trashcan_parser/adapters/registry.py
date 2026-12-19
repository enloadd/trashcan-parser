"""Реестр адаптеров: точный хост или его поддомен → slap-mode для незнакомых."""
from __future__ import annotations

from yarl import URL

from .base import Adapter


class Registry:
    def __init__(self, fallback: Adapter) -> None:
        self._fallback = fallback
        self._hosts: list[tuple[str, Adapter]] = []

    def add(self, adapter: Adapter, *hosts: str) -> None:
        """hosts: «ouo.io» покрывает и сам домен, и его поддомены (www.ouo.io)."""
        self._hosts.extend((host.lower(), adapter) for host in hosts)
        self._hosts.sort(key=lambda item: len(item[0]), reverse=True)  # длинный суффикс приоритетнее

    def for_url(self, url: str) -> Adapter:
        host = URL(url).host or ""
        for suffix, adapter in self._hosts:
            if host == suffix or host.endswith("." + suffix):
                return adapter
        return self._fallback

    def knows(self, url: str) -> bool:
        """У хоста есть свой адаптер, а не общий slap-mode."""
        return self.for_url(url) is not self._fallback
