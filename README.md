# trashcan-parser

Массовый резолвер контентных линков (шортнеры, файлообменники, борды) в прямые ссылки на фото/видео
с поверхностной разметкой. Приоритет — найти фото/видео. Все запросы идут через прокси со статусом
«рабочие» из БД harvester (`proxy.db_path` в конфиге).

**Статус: Фаза 0 — каркас.** Хостовые адаптеры, health-checker прокси, Redis, Postgres, Playwright — Фазы 1–2.

## Запуск

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows
pip install -e ".[dev]"
pytest                            # 80 тестов, внешние сервисы не нужны

trashcan proxies                              # что загрузилось из БД по статусу «рабочие»
trashcan check <url> [url ...]                # резолв URL с логом хопов (через прокси из БД)
trashcan run urls.txt --out data/out.jsonl    # конвейер: файл URL → вердикты, прямые ссылки, теги
trashcan run urls.txt --direct                # без прокси: только локальные тесты (светит ваш IP)
```

`urls.txt` — по URL на строке, `#` — комментарий, `-` вместо файла — stdin.
Флаги `-c/--config` и `--log-level` работают до и после подкоманды.

В конце `run` печатается отчёт: url/min, req/min, вердикты, классы ошибок, латентность хопов,
вердикт по KPI. Если KPI не выполнен — автоматическая причина (прокси / rate-limit хоста / латентность).
Без прокси вердикт по KPI не выдаётся: локальный прогон его не доказывает.

## Конвейер

```
producer (нормализация, Bloom-дедуп) → очередь → N воркеров → очередь → sink (пачками)
                                                   │
                                       acquire прокси → адаптер хоста → маркировка → report прокси
```

Обе очереди ограничены — обратное давление без блокировок. Сбой одного URL записывается как `error`,
конвейер едет дальше; падение стадии (например, sink) всплывает сразу, а не вешает прогон.

Вердикты по исходному URL:

| статус | смысл |
|---|---|
| `ok` | найдены прямые ссылки на медиа |
| `no_media` | страница жива, медиа нет |
| `dead` | 404/410 или пустая страница — явно, а не таймаут-молчанием |
| `banned` | 403/429 — хост отверг прокси |
| `error` | сбой транспорта/адаптера, URL — кандидат на ретрай |

Схема записи (одна строка JSONL на URL): `url, status, final_url, error, error_kind, proxy,
elapsed_ms, hops[{url,status,content_type,ms}], ts, media[{direct_url, media_type, file_name, tags[]}]`.

## Структура

```
src/trashcan_parser/
  core/       config.py (TOML + env, KPI)   models.py (Response, Hop, ResolveResult, Record)
              transport.py (aiohttp, сессия на прокси)   resolver.py (движок, walk по цепочке)
              pipeline.py (конвейер, Stats, отчёт KPI)   dedupe.py (Bloom)   loop.py
  adapters/   base.py (контракт)   registry.py (хост → адаптер)   slap.py (незнакомый хост)
  proxy/      base.py (контракт пула)   models.py (Proxy, ProxyState)   sqlite_source.py (БД harvester)
              local_pool.py (LocalPool, DirectPool)
  marker/     marker.py (тип по расширению/Content-Type)
  storage/    base.py (Sink)   memory.py   jsonl.py
tests/        локальный сайт-мок + сборка конвейера без прокси (conftest.py)
```

## Адаптер для нового хоста — один файл

1. `src/trashcan_parser/adapters/foo.py`:

```python
from trashcan_parser.adapters.slap import page_verdict
from trashcan_parser.core.models import MediaLink, ResolveResult, Status

class FooAdapter:
    hosts = ("foo.com",)  # покрывает и поддомены

    async def resolve(self, ctx, url) -> ResolveResult:
        # от дешёвого к дорогому, стоп на первом попадании:
        # direct-url по ID → regex/css по HTML → редирект-цепочка (ctx.walk) → Playwright
        page = await ctx.walk(url)
        return page_verdict(url, page)   # общий вердикт по странице; или ResolveResult(..., media=[MediaLink(...)])
```

2. Одна строка в `cli.build_registry()`: `registry.add(FooAdapter(), "foo.com")`.

Инструменты адаптера: `ctx.fetch(url)` — один запрос через выданный прокси; `ctx.walk(url)` — проход по
редирект-цепочке до `resolve.max_hops` с логом хопов. Незнакомый хост уходит в slap-mode (цепочка + regex
по всему телу).

## Конфиг

`config.toml`; переменные окружения перекрывают файл: `TRASHCAN__PIPELINE__CONCURRENCY=128`,
`TRASHCAN__PROXY__DB_PATH=...`. Путь к конфигу — `-c` или `TRASHCAN_CONFIG`. Неизвестный ключ — ошибка.

KPI (`[kpi]`): `validate_req_min = 800` при 20 живых прокси, `end_to_end_url_min = 400`.

## Решения по стеку

- **aiohttp + aiohttp-socks**, одна `ClientSession` на прокси: httpx умеет только SOCKS5, а в пуле
  около трети socks4. Изоляция cookie, keep-alive и закрытие сессии при бане получаются сами.
- Схемы и режим DNS как в harvester: тип `https` — HTTP-прокси с CONNECT; socks5 — DNS на стороне
  прокси; socks4 — DNS локально (эти прокси не говорят SOCKS4a).
- **respx не работает с aiohttp** — тесты гоняют настоящий локальный aiohttp-сервер и фейковый пул.
- uvloop — условная зависимость (на Windows недоступен).
- Python 3.12+, проверено на 3.15 / Windows (в `aiohttp>=3.14` `ClientResponse.close()` синхронный).
