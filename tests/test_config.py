"""Конфиг: TOML + перекрытия окружением, KPI зашиты по умолчанию."""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from trashcan_parser.core.config import Settings

TOML = """
[proxy]
db_path = 'C:/data/proxies.db'
statuses = ["working", "valid"]

[pipeline]
concurrency = 128
queue_size = 100

[kpi]
validate_req_min = 800
end_to_end_url_min = 400
"""


@pytest.fixture
def config_file(tmp_path, monkeypatch):
    monkeypatch.delenv("TRASHCAN_CONFIG", raising=False)
    path = tmp_path / "config.toml"
    path.write_text(TOML, encoding="utf-8")
    return path


def test_loads_toml_and_keeps_defaults_for_the_rest(config_file):
    settings = Settings.load(config_file)

    assert settings.proxy.db_path.as_posix() == "C:/data/proxies.db"
    assert settings.proxy.statuses == ("working", "valid")
    assert (settings.pipeline.concurrency, settings.pipeline.queue_size, settings.pipeline.batch_size) == (128, 100, 500)
    assert settings.resolve.max_hops == 10


def test_environment_overrides_file_only_for_named_fields(config_file, monkeypatch):
    monkeypatch.setenv("TRASHCAN__PIPELINE__CONCURRENCY", "7")
    monkeypatch.setenv("TRASHCAN__PROXY__DB_PATH", "D:/other.db")
    monkeypatch.setenv("TRASHCAN__HTTP__TIMEOUT_TOTAL_S", "12.5")

    settings = Settings.load(config_file)

    assert settings.pipeline.concurrency == 7
    assert settings.pipeline.queue_size == 100  # соседнее поле из файла уцелело
    assert settings.proxy.db_path.as_posix() == "D:/other.db"
    assert settings.http.timeout_total_s == 12.5


def test_unknown_key_is_an_error_not_a_silently_ignored_typo(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("[pipeline]\nconcurency = 8\n", encoding="utf-8")

    with pytest.raises(ValidationError):
        Settings.load(path)


def test_explicit_missing_file_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        Settings.load(tmp_path / "nope.toml")


def test_kpi_defaults_are_baked_in():
    settings = Settings.model_validate({"proxy": {"db_path": "x.db"}})

    assert (settings.kpi.validate_req_min, settings.kpi.end_to_end_url_min, settings.kpi.live_proxies_baseline) == (800, 400, 20)
