"""Хранение: контракт sink и реализации (memory, jsonl; postgres — Фаза 2)."""
from __future__ import annotations

from ..core.config import StorageConfig
from .base import Sink
from .jsonl import JsonlSink
from .memory import MemorySink


def build_sink(cfg: StorageConfig) -> Sink:
    if cfg.kind == "memory":
        return MemorySink()
    return JsonlSink(cfg.path)


__all__ = ["Sink", "MemorySink", "JsonlSink", "build_sink"]
