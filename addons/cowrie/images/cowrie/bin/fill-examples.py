#!/usr/bin/env python3
"""Replace the sample values in the decoy's settings files by the installation's own.

The repository is public, so passwords and keys in honeyfs/ are the marked
sample value below. At start every one becomes a value made from a random key
that only this installation has: different for each setting, and the same again
after an image change has brought the sample back.

Usage: fill-examples.py <honeyfs-dir> <key-file>
"""

import hashlib
import hmac
import os
import re
import sys
from pathlib import Path

SAMPLE = "DECOY_ONLY_public_example"
SETTING = re.compile(rf"^([A-Za-z0-9_.-]+)(\s*[=:].*?){SAMPLE}", re.MULTILINE)
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def installation_key(path: Path) -> bytes:
    """The key, made on the first start."""
    try:
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
            out.write(os.urandom(32))
    except FileExistsError:
        pass
    key = path.read_bytes()
    if len(key) != 32:
        raise SystemExit(f"fill-examples: {path} is not a key of 32 bytes")
    return key


def value_for(key: bytes, name: str) -> str:
    digest = hmac.new(key, name.encode(), hashlib.sha512).digest()
    length = 24 + digest[0] % 9
    return "".join(ALPHABET[byte % len(ALPHABET)] for byte in digest[1 : length + 1])


def fill(honeyfs: Path, key: bytes) -> int:
    """Rewrite the files that hold a sample value; returns how many."""
    changed = 0
    for folder in ("etc", "home", "opt", "root", "srv", "var"):
        for path in sorted((honeyfs / folder).rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            data = path.read_bytes()
            if SAMPLE.encode() not in data:
                continue
            where = path.relative_to(honeyfs)
            text = SETTING.sub(
                lambda m, where=where: m[1] + m[2] + value_for(key, f"{where}:{m[1]}"),
                data.decode("utf-8", "surrogateescape"),
            )
            if SAMPLE in text:
                print(f"fill-examples: WARNING {where} has a sample value without a setting")
            path.write_text(text, encoding="utf-8", errors="surrogateescape")
            changed += 1
    return changed


if __name__ == "__main__":
    count = fill(Path(sys.argv[1]), installation_key(Path(sys.argv[2])))
    print(f"fill-examples: own values in {count} files")
