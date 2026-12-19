"""MEGA: кодирование ключей и расшифровка имён — на синтетическом листинге, собранном тем же шифрованием."""
from __future__ import annotations

import json

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from trashcan_parser.adapters import mega as M
from trashcan_parser.core.models import KIND_OK, KIND_SERVER, MediaLink, Response, Status


def encrypt_ecb(key: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def encrypt_cbc(key: bytes, data: bytes) -> bytes:
    pad = 16 - len(data) % 16
    encryptor = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()
    return encryptor.update(data + bytes([pad]) * pad) + encryptor.finalize()


def wrap(node_key: bytes, share_key: bytes) -> str:
    return M.b64encode(encrypt_ecb(share_key, node_key))


def attrs(name: str, node_key: bytes) -> str:
    return M.b64encode(encrypt_cbc(M.attr_key(node_key), b"MEGA" + json.dumps({"n": name}).encode()))


def listing() -> tuple[list[dict], bytes]:
    share = bytes(range(16))
    root = bytes(range(16, 32))
    sub = bytes(range(32, 48))
    photo = bytes(range(48, 80))
    clip = bytes(range(80, 112))
    archive = bytes(range(112, 144))
    nodes = [
        {"h": "ROOT0001", "p": "OWNER000", "t": 1, "k": f"ROOT0001:{wrap(root, share)}", "a": attrs("Album", root)},
        {"h": "SUB00001", "p": "ROOT0001", "t": 1, "k": f"ROOT0001:{wrap(sub, share)}/xOTHERS:{wrap(sub, bytes(16))}", "a": attrs("Covers", sub)},
        {"h": "PHOTO001", "p": "SUB00001", "t": 0, "k": f"ROOT0001:{wrap(photo, share)}", "a": attrs("cover.jpg", photo), "s": 1000},
        {"h": "CLIP0001", "p": "SUB00001", "t": 0, "k": f"ROOT0001:{wrap(clip, share)}", "a": attrs("clip.mp4", clip), "s": 2000},
        {"h": "ARCH0001", "p": "SUB00001", "t": 0, "k": f"ROOT0001:{wrap(archive, share)}", "a": attrs("pack.zip", archive), "s": 3000},
        {"h": "BROKEN01", "p": "SUB00001", "t": 0, "k": "ROOT0001:###", "a": "###", "s": 1},
    ]
    return nodes, share


def test_base64_matches_the_mega_formats():
    assert M.b64decode(M.b64encode(bytes(range(16)))) == bytes(range(16))
    assert len(M.b64encode(bytes(16))) == 22 and len(M.b64encode(bytes(32))) == 43  # ключ папки / ключ файла
    assert M.b64decode("AAAAAAAAAAAAAAAAAAAAAA") == bytes(16) and M.b64decode("AAAAAAAAAAAAAAAAAAAAAg") == bytes(15) + b"\x02"


def test_attr_key_of_a_file_is_xor_of_halves():
    assert M.attr_key(bytes(range(1, 17)) + bytes(range(17, 33))) == bytes(a ^ b for a, b in zip(range(1, 17), range(17, 33)))
    assert M.attr_key(bytes(range(16))) == bytes(range(16))  # папка — ключ как есть


def test_wrapped_key_formats():
    assert M._wrapped_key("KEYONLY000000000000000000000000000", "Nq0RVT6D") == "KEYONLY000000000000000000000000000"
    assert M._wrapped_key("Nq0RVT6D:FORPARENT000000000000000000", "Nq0RVT6D") == "FORPARENT000000000000000000"
    # два общих доступа: берём пару с handle публикации, а не первый попавшийся
    two = "4iFVwTjL:OTHERSHARE00000000000000000000/Nq0RVT6D:FORPARENT000000000000000000"
    assert M._wrapped_key(two, "Nq0RVT6D") == "FORPARENT000000000000000000"
    assert M._wrapped_key("a:1/b:2", "zzz") is None  # publication handle not listed, several pairs → not ours


def test_folder_files_decrypts_names_and_keeps_only_media():
    nodes, share = listing()
    key = M.b64encode(share)

    files = M.folder_files(nodes, "PUBLIC01", key)

    assert files == [("PHOTO001", "cover.jpg"), ("CLIP0001", "clip.mp4")]  # архив, папки и битый узел не попали
    assert M.folder_links("PUBLIC01", key, files) == [
        MediaLink(f"https://mega.nz/folder/PUBLIC01#{key}/file/PHOTO001", "", "cover.jpg"),
        MediaLink(f"https://mega.nz/folder/PUBLIC01#{key}/file/CLIP0001", "", "clip.mp4"),
    ]


def test_folder_files_without_a_listing_root_is_empty():
    assert M.folder_files([], "PUBLIC01", "AAAAAAAAAAAAAAAAAAAAAA") == []


def test_modern_link_converts_legacy_forms():
    file_key = M.b64encode(bytes(32))

    def modern(url: str) -> str:
        found = M.LEGACY_LINK.search(url)
        assert found is not None, url
        return M.modern_link(found)

    assert modern(f"https://mega.co.nz/#!QzlRkbDT!{file_key}") == f"https://mega.nz/file/QzlRkbDT#{file_key}"
    assert modern("https://mega.nz/#F!lqNTSShJ!qWitNnxUyr-XwcxFRwAPPQ") == "https://mega.nz/folder/lqNTSShJ#qWitNnxUyr-XwcxFRwAPPQ"
    assert modern("https://mega.io/#F!lqNTSShJ!qWitNnxUyr-XwcxFRwAPPQ!QzlRkbDT") == (
        "https://mega.nz/folder/lqNTSShJ#qWitNnxUyr-XwcxFRwAPPQ/file/QzlRkbDT"
    )
    assert M.LEGACY_LINK.search(f"https://mega.nz/file/QzlRkbDT#{file_key}") is None  # современный вид — не старый


def test_api_codes_map_to_verdicts():
    def verdict(body: str) -> M.ResolveResult:
        response = Response(url="https://g.api.mega.co.nz/cs", status=200, content_type="application/json", body=body.encode())
        return M.api_verdict("https://mega.nz/x", response)

    gone = verdict("-9")  # так API отвечает на файл из папки по его собственному handle (поймано вживую)
    assert (gone.status, gone.error, gone.error_kind) == (Status.DEAD, "api -9", KIND_OK)
    limited = verdict("[-5]")
    assert (limited.status, limited.error_kind) == (Status.BANNED, KIND_OK)  # лимит: с другого прокси выйдет
    broken = verdict("[-2]")  # так ответил файл, которого больше нет (поймано вживую): повторить, не обвиняя прокси
    assert (broken.status, broken.error, broken.error_kind) == (Status.ERROR, "api -2", KIND_SERVER)
    shield = verdict("<html>Just a moment</html>")
    assert (shield.status, shield.error) == (Status.ERROR, "unexpected api response")  # не JSON — не «медиа нет»


def test_attr_name_formats():
    assert M.attr_name("n:old name\x00c:hash") == "old name"
    assert M.attr_name('MEGA{"n":"new name","c":"x"}') == "new name"
    assert M.attr_name("garbage") is None and M.attr_name(None) is None and M.attr_name("") is None
