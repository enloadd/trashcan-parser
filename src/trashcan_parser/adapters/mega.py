"""MEGA: файлы публичной папки — через API, имена расшифровываются ключом из ссылки.

MEGA шифрует имена файлов: листинг отдаёт атрибуты шифром, ключ каждого узла завёрнут ключом публикации,
а тот лежит в ссылке (`#…`). Нужны AES-ECB (развернуть ключи узлов) и AES-CBC с нулевым IV (атрибуты).
Тело файла не трогаем: оно шифрованное, его берут клиенты MEGA по ссылке с ключом.

Виды ссылок:
    /folder/{папка}#{ключ}               папка: один запрос листинга, файлы вместе с вложенными
    /folder/{папка}#{ключ}/file/{файл}   файл в папке: тот же листинг, берётся один файл
    /file/{файл}#{ключ}                  отдельный файл: один запрос атрибутов
Файл из папки по своему handle API не отдаёт (вживую: -9, с контекстом папки -2), поэтому ссылка на
него — через папку, а не /file/{handle}#{ключ}.
"""
from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ..core.media import type_by_name
from ..core.models import KIND_SERVER, MediaLink, ResolveResult, Response, Status

if TYPE_CHECKING:
    from ..core.resolver import ResolveContext

API = "https://g.api.mega.co.nz/cs?id=0&n={handle}&v=3"
WEB = "https://mega.nz"
HANDLE = r"(?P<handle>[A-Za-z0-9_-]{8})"
FOLDER_KEY = r"(?P<key>[A-Za-z0-9_-]{22})"  # 16 байт
FILE_KEY = r"(?P<key>[A-Za-z0-9_-]{43})"  # 32 байт
FOLDER_LINK = re.compile(r"mega\.(?:nz|io)/folder/" + HANDLE + "#" + FOLDER_KEY + r"(?:/file/(?P<file>[A-Za-z0-9_-]{8}))?")
FILE_LINK = re.compile(r"mega\.(?:nz|io)/file/" + HANDLE + "#" + FILE_KEY)
#: Ссылка старого вида (до 2020): /#!{файл}!{ключ}, /#F!{папка}!{ключ}, /#F!{папка}!{ключ}!{файл}
LEGACY_LINK = re.compile(
    r"mega\.(?:co\.)?(?:nz|io)/#(?P<folder>F)?!(?P<handle>[A-Za-z0-9_-]{8})!(?P<key>[A-Za-z0-9_-]{22,43})(?:!(?P<file>[A-Za-z0-9_-]{8}))?"
)
#: Числовые ответы API — коды ошибок (документация MEGA). Вживую пойманы -9 (файл из папки по своему handle)
#: и -2 (EINTERNAL). -9/-13 ENOENT и -11 EACCESS — ссылки нет; -4 EAGAIN и -5 ERATELIMIT — с другого IP выйдет.
DEAD_CODES = frozenset({-9, -11, -13})
RATE_CODES = frozenset({-4, -5})
#: Алфавит MEGA — URL-safe base64 без выравнивания: 16 байт → 22 символа, 32 байта → 43 символа.
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
MAX_FOLDER_NODES = 5000
File = tuple[str, str]  # (handle, имя)


def b64decode(text: str) -> bytes:
    value = 0
    for char in text:
        value = value * 64 + ALPHABET.index(char)
    size = len(text) * 6 // 8
    return (value >> (len(text) * 6 - size * 8)).to_bytes(size, "big")  # хвостовые биты выравнивания отбрасываются


def b64encode(raw: bytes) -> str:
    value = int.from_bytes(raw, "big") << (-len(raw) * 8) % 6  # выравнивание снизу, как в base64
    digits = []
    for _ in range((len(raw) * 8 + 5) // 6):
        digits.append(ALPHABET[value & 63])
        value >>= 6
    return "".join(reversed(digits))


def _aes_ecb(key: bytes, data: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def unwrap_key(encrypted: str, parent_key: bytes) -> bytes:
    """Ключ узла зашифрован ключом родителя (AES-ECB)."""
    return _aes_ecb(parent_key, b64decode(encrypted))


def attr_key(node_key: bytes) -> bytes:
    """AES-ключ атрибутов узла. У папки ключ 16 байт. У файла — 32: вторая половина служит nonce для
    данных, а атрибуты шифруются XOR-ом половин."""
    if len(node_key) == 32:
        return bytes(a ^ b for a, b in zip(node_key[:16], node_key[16:]))
    return node_key[:16]


def decrypt_attrs(attrs: str, node_key: bytes) -> str | None:
    """Атрибуты узла: AES-CBC с нулевым IV; внутри имя и прочее."""
    try:
        decryptor = Cipher(algorithms.AES(attr_key(node_key)), modes.CBC(bytes(16))).decryptor()
        plain = decryptor.update(b64decode(attrs)) + decryptor.finalize()
    except ValueError:  # не кратно блоку или не base64 — атрибуты битые
        return None
    pad = plain[-1] if plain else 0
    if 1 <= pad <= 16 and plain.endswith(bytes([pad]) * pad):  # PKCS#7; встречается и выравнивание нулями
        plain = plain[:-pad]
    return plain.decode("utf-8", errors="replace").strip("\x00")


def attr_name(attrs: str | None) -> str | None:
    """Имя файла из расшифрованных атрибутов: «n:имя» в старом формате, JSON {"n": "имя"} в новом."""
    if not attrs:
        return None
    if attrs.startswith("n:"):
        return attrs[2:].split("\x00")[0] or None
    brace = attrs.find("{")
    if brace != -1:
        try:
            data = json.loads(attrs[brace:])
        except ValueError:
            return None
        if isinstance(data, dict) and isinstance(data.get("n"), str):
            return data["n"]
    return None


def _wrapped_key(material: str, share_handle: str) -> str | None:
    """Завёрнутый ключ узла из поля k. Форматы: «ключ» (старый) либо пары «handle:ключ/handle:ключ» —
    по одной на каждый общий доступ; узлы публичной папки несут пару с handle корня публикации."""
    entries = [entry.split(":", 1) for entry in material.split("/")]
    if len(entries) == 1 and len(entries[0]) == 1:
        return entries[0][0]
    by_handle = {handle: key[0] for handle, *key in entries if key}
    if share_handle in by_handle:
        return by_handle[share_handle]
    return next(iter(by_handle.values())) if len(by_handle) == 1 else None


def folder_files(nodes: list[dict], public_handle: str, share_key: str) -> list[File]:
    """Фото/видео публичной папки с расшифрованными именами, вложенные тоже: (handle, имя).

    В публикации ключи всех узлов завёрнуты ключом из ссылки (пары с другими handle — другие общие
    доступы узла, они не нужны). Корень публикации — папка, чей родитель вне листинга; в её поле k
    лежит её собственный ключ, завёрнутый тем же ключом из ссылки. Файл без расшифрованного имени
    остаётся без типа — не медиа.
    """
    handles = {node.get("h") for node in nodes}
    root = next((node for node in nodes if node.get("t") == 1 and node.get("h") in handles and node.get("p") not in handles), None)
    root = root or next((node for node in nodes if node.get("h") == public_handle and node.get("t") == 1), None)
    if root is None:
        return []
    share_handle = root["h"]
    share = b64decode(share_key)
    keys: dict[str, bytes] = {}
    for node in nodes:
        wrapped = _wrapped_key(node.get("k") or "", share_handle) if isinstance(node.get("k"), str) else None
        if wrapped is None or not isinstance(node.get("h"), str):
            continue
        try:
            keys[node["h"]] = unwrap_key(wrapped, share)
        except ValueError:
            continue
    files: list[File] = []
    for node in nodes:
        if node.get("t") != 0 or not isinstance(node.get("a"), str) or node.get("h") not in keys:  # t=0 — файл
            continue
        name = attr_name(decrypt_attrs(node["a"], keys[node["h"]]))
        if name and type_by_name(name):
            files.append((node["h"], name))
            if len(files) >= MAX_FOLDER_NODES:
                break
    return files


def folder_links(folder: str, share_key: str, files: list[File]) -> list[MediaLink]:
    """Ссылка на файл папки — /folder/{папка}#{ключ}/file/{файл}: открыть файл по его собственному handle нельзя."""
    return [MediaLink(f"{WEB}/folder/{folder}#{share_key}/file/{handle}", "", name) for handle, name in files]


def modern_link(m: re.Match[str]) -> str:
    """Ссылка старого вида — в современную. /#F!{папка}!{ключ}!{файл} → /folder/{папка}#{ключ}/file/{файл}."""
    link = f"{WEB}/{'folder' if m['folder'] else 'file'}/{m['handle']}#{m['key']}"
    return f"{link}/file/{m['file']}" if m["folder"] and m["file"] else link


def _listing(resp: Response) -> list[dict] | None:
    try:
        data = json.loads(resp.text)
    except ValueError:
        return None
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and isinstance(item.get("f"), list):
                return item["f"]
    return None


def api_verdict(url: str, resp: Response) -> ResolveResult:
    """API ответил не данными, а кодом ошибки — числом (в списке или без): мёртвая ссылка / лимит / сбой.
    Не число и не JSON — сбой хоста или щит: error, чтобы повторить и не соврать."""
    try:
        data = json.loads(resp.text)
    except ValueError:
        data = None
    if isinstance(data, list) and data and isinstance(data[0], int):
        data = data[0]
    code = data if isinstance(data, int) else None
    if code in DEAD_CODES:
        return ResolveResult(url, Status.DEAD, final_url=url, error=f"api {code}")
    if code in RATE_CODES:
        return ResolveResult(url, Status.BANNED, final_url=url, error=f"api {code}")
    reason = f"api {code}" if code is not None else "unexpected api response"
    return ResolveResult(url, Status.ERROR, final_url=url, error=reason, error_kind=KIND_SERVER)


def _failed(url: str, resp: Response) -> ResolveResult:
    return ResolveResult(url, Status.ERROR, final_url=url, error=resp.error, error_kind=resp.error_kind)


async def _api(ctx: ResolveContext, handle: str, payload: list[dict]) -> Response:
    return await ctx.step(
        API.format(handle=handle), method="POST", data=json.dumps(payload),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )


async def mega_folder(ctx: ResolveContext, url: str, m: re.Match[str]) -> ResolveResult:
    """Папка или файл в ней: один запрос листинга, по файлам не ходим."""
    resp = await _api(ctx, m["handle"], [{"a": "f", "c": 1, "r": 1}])
    if not resp.ok:
        return _failed(url, resp)
    nodes = _listing(resp)
    if nodes is None:
        return api_verdict(url, resp)
    files = folder_files(nodes, m["handle"], m["key"])
    if m["file"] is not None:
        files = [file for file in files if file[0] == m["file"]]
        if not files:
            return ResolveResult(url, Status.DEAD, final_url=url, error="file not in folder")
    links = folder_links(m["handle"], m["key"], files)
    return ResolveResult(url, Status.OK if links else Status.NO_MEDIA, final_url=url, media=links)


async def mega_file(ctx: ResolveContext, url: str, m: re.Match[str]) -> ResolveResult:
    """Отдельный файл: имя — из атрибутов (один запрос API), прямая ссылка — сама ссылка с ключом."""
    resp = await _api(ctx, m["handle"], [{"a": "g", "g": 1, "n": m["handle"], "p": m["key"]}])
    if not resp.ok:
        return _failed(url, resp)
    try:
        info = json.loads(resp.text)
    except ValueError:
        info = None
    if not isinstance(info, dict) or not isinstance(info.get("at"), str):
        return api_verdict(url, resp)
    name = attr_name(decrypt_attrs(info["at"], b64decode(m["key"]))) or ""
    if type_by_name(name) is None:  # архив, документ или имя не расшифровалось — не фото/видео
        return ResolveResult(url, Status.NO_MEDIA, final_url=url)
    return ResolveResult(url, Status.OK, final_url=url, media=[MediaLink(f"{WEB}/file/{m['handle']}#{m['key']}", "", name)])


async def legacy_mega(ctx: ResolveContext, url: str, m: re.Match[str]) -> ResolveResult:
    """Ссылка до 2020 года: та же папка или файл, API тот же — приводим адрес и разбираем современным правилом."""
    modern = modern_link(m)
    if "/folder/" in modern:
        return await mega_folder(ctx, url, FOLDER_LINK.search(modern))
    return await mega_file(ctx, url, FILE_LINK.search(modern))
