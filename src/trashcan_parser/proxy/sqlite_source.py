"""Источник прокси: БД harvester (SQLite). Читаем только «рабочие» и только читаем — БД чужая."""
from __future__ import annotations

import sqlite3
from pathlib import Path

from .models import SCHEMES, Proxy

QUERY = (
    'SELECT fp, ip, port, type, "user", "pass", country, latency_ms, source FROM proxies '
    "WHERE status IN ({statuses}) AND type IN ({types}) ORDER BY latency_ms"
)


def load_working(
    db_path: Path | str, statuses: tuple[str, ...] = ("working",), types: tuple[str, ...] = tuple(SCHEMES)
) -> list[Proxy]:
    """Прокси с нужным статусом, сначала самые быстрые."""
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(f"БД прокси не найдена: {path}")
    query = QUERY.format(statuses=_placeholders(statuses), types=_placeholders(types))
    connection = _connect(path)
    try:
        rows = connection.execute(query, (*statuses, *types)).fetchall()
    finally:
        connection.close()
    return [
        Proxy(fp=fp, ip=ip, port=port, type=kind, user=user, password=password, country=country, latency_ms=latency, source=source or "")
        for fp, ip, port, kind, user, password, country, latency, source in rows
    ]


def _placeholders(values: tuple[str, ...]) -> str:
    return ",".join("?" * len(values))


def _connect(path: Path) -> sqlite3.Connection:
    """mode=ro не открывает WAL-базу без -shm (harvester не запущен) — тогда обычное подключение, всё равно только SELECT."""
    try:
        connection = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=5)
        connection.execute("SELECT 1 FROM proxies LIMIT 1").fetchone()
        return connection
    except sqlite3.OperationalError:
        return sqlite3.connect(path, timeout=5)
