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
NAME = re.compile(r"""([A-Za-z0-9_.-]+)["']?\s*[=:]""")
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


def own_values(text: str, where: str, key: bytes) -> str:
    """Replace every sample. The value hangs on the setting's name before it on
    the line; without a name, on the place in the file."""
    lines = text.split("\n")
    for number, line in enumerate(lines):
        first, *rest = line.split(SAMPLE)
        before, out = first, [first]
        for count, after in enumerate(rest):
            name = NAME.search(before)
            setting = name[1] if name else f"line {number + 1}.{count + 1}"
            out += [value_for(key, f"{where}:{setting}"), after]
            before = after
        lines[number] = "".join(out)
    return "\n".join(lines)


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
            text = own_values(data.decode("utf-8", "surrogateescape"), str(where), key)
            path.write_bytes(text.encode("utf-8", "surrogateescape"))
            changed += 1
    return changed


if __name__ == "__main__":
    count = fill(Path(sys.argv[1]), installation_key(Path(sys.argv[2])))
    print(f"fill-examples: own values in {count} files")
