"""Событийный цикл: обработчик шума Windows глушит только известный сброс соединения."""
from __future__ import annotations

import asyncio
import logging
import sys

import pytest

from trashcan_parser.core.loop import hush_windows_connection_resets, is_windows_reset_noise

NOISE = {
    "message": "Exception in callback _ProactorBasePipeTransport._call_connection_lost()",
    "exception": ConnectionResetError(10054, "Удаленный хост принудительно разорвал существующее подключение"),
}


def test_noise_is_recognized_narrowly():
    assert is_windows_reset_noise(NOISE)
    assert not is_windows_reset_noise({"message": "Exception in callback foo()", "exception": ConnectionResetError()})
    assert not is_windows_reset_noise({"message": NOISE["message"], "exception": RuntimeError("real bug")})
    assert not is_windows_reset_noise({"message": NOISE["message"]})


@pytest.mark.skipif(sys.platform != "win32", reason="глушилка ставится только на Windows")
async def test_handler_signature_fits_asyncio_and_keeps_real_errors(caplog):
    """asyncio вызывает handler(loop, context): проверяем настоящий вызов через цикл, а не сигнатуру на глаз."""
    hush_windows_connection_resets()
    loop = asyncio.get_running_loop()

    with caplog.at_level(logging.ERROR, logger="asyncio"):
        loop.call_exception_handler(NOISE)
        assert not caplog.records

        loop.call_exception_handler({"message": "Exception in callback foo()", "exception": RuntimeError("real bug")})
        assert any("Exception in callback" in record.getMessage() for record in caplog.records)
