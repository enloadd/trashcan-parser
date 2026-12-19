"""Событийный цикл: uvloop там, где он есть (на Windows недоступен — остаётся штатный)."""
from __future__ import annotations

import asyncio
import sys


def install_best_event_loop() -> str:
    """Возвращает имя установленного цикла."""
    try:
        import uvloop
    except ImportError:
        return sys.platform
    asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
    return "uvloop"


def is_windows_reset_noise(context: dict[str, object]) -> bool:
    """Windows/Proactor: закрытие сокета, сброшенного прокси, печатает трейсбек ConnectionResetError
    из _call_connection_lost. При сотнях запросов в минуту это топит логи — распознаём только этот шум."""
    return isinstance(context.get("exception"), ConnectionResetError) and "_call_connection_lost" in str(
        context.get("message")
    )


def hush_windows_connection_resets() -> None:
    """Ставит на текущий цикл обработчик, который молча глотает шум из is_windows_reset_noise, остальное — как обычно."""
    if sys.platform != "win32":
        return
    loop = asyncio.get_running_loop()

    def handler(loop: asyncio.AbstractEventLoop, context: dict[str, object]) -> None:
        if not is_windows_reset_noise(context):
            loop.default_exception_handler(context)

    loop.set_exception_handler(handler)
