"""Источник прокси: читаем «рабочие» из БД harvester (схема — как в реальной БД)."""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from trashcan_parser.proxy.models import Proxy
from trashcan_parser.proxy.sqlite_source import load_working

SCHEMA = """
CREATE TABLE proxies (
    fp TEXT PRIMARY KEY, ip TEXT NOT NULL, port INTEGER NOT NULL, type TEXT NOT NULL,
    "user" TEXT, "pass" TEXT, anon_level TEXT, speed_kbps REAL, ttfb_ms REAL, target_ttfb_ms REAL,
    avito_ok INTEGER NOT NULL DEFAULT 0, country TEXT, exit_ip TEXT, latency_ms REAL,
    source TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, last_check TEXT, next_check TEXT,
    dead_at TEXT, last_error TEXT, fail_count INTEGER NOT NULL DEFAULT 0,
    success_count INTEGER NOT NULL DEFAULT 0, first_seen TEXT NOT NULL, last_detail TEXT,
    UNIQUE (ip, port, type)
)
"""
ROWS = [
    # fp, ip, port, type, user, pass, country, latency_ms, source, status
    ("slow", "10.0.0.1", 8080, "http", None, None, "RU", 900.0, "list-a", "working"),
    ("fast", "10.0.0.2", 1080, "socks5", None, None, "NL", 120.0, "list-b", "working"),
    ("s4", "10.0.0.3", 1080, "socks4", "u", "p:w", "BD", 300.0, "list-c", "working"),
    ("dead", "10.0.0.4", 8080, "http", None, None, None, 50.0, "list-a", "dead"),
    ("valid", "10.0.0.5", 3128, "http", None, None, None, 80.0, "list-a", "valid"),
]


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    path = tmp_path / "proxies.db"
    con = sqlite3.connect(path)
    try:
        con.executescript(SCHEMA)
        con.executemany(
            "INSERT INTO proxies (fp, ip, port, type, user, pass, country, latency_ms, source, status, first_seen)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            [row + ("2026-12-19T00:00:00Z",) for row in ROWS],
        )
        con.commit()
    finally:
        con.close()
    return path


def test_loads_only_requested_statuses_sorted_by_latency(db_path):
    proxies = load_working(db_path)

    assert [(proxy.fp, proxy.type) for proxy in proxies] == [("fast", "socks5"), ("s4", "socks4"), ("slow", "http")]


def test_status_filter_is_configurable(db_path):
    assert [proxy.fp for proxy in load_working(db_path, statuses=("valid",))] == ["valid"]


def test_type_filter_and_url_schemes(db_path):
    socks = load_working(db_path, types=("socks4", "socks5"))

    assert [proxy.url for proxy in socks] == ["socks5://10.0.0.2:1080", "socks4://u:p%3Aw@10.0.0.3:1080"]  # логин/пароль кодируются
    assert load_working(db_path, types=("https",)) == []  # https-тип в БД нет


def test_https_type_is_plain_http_proxy_scheme():
    proxy = Proxy(fp="x", ip="1.2.3.4", port=3128, type="https")

    assert (proxy.scheme, proxy.url, proxy.endpoint) == ("http", "http://1.2.3.4:3128", "1.2.3.4:3128")


def test_dns_mode_per_socks_type():
    """socks4 — DNS локально (прокси не говорят SOCKS4a), socks5 — на стороне прокси, как у harvester."""
    assert Proxy(fp="a", ip="1.1.1.1", port=1080, type="socks4").remote_dns is False
    assert Proxy(fp="b", ip="1.1.1.1", port=1080, type="socks5").remote_dns is True
    assert Proxy(fp="c", ip="1.1.1.1", port=8080, type="http").remote_dns is False


def test_missing_db_is_explicit(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        load_working(tmp_path / "nope.db")
