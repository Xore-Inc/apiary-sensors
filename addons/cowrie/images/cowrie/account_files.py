"""Make the accounts of accounts.txt exist in the decoy's fake file system.

An account that can sign in has a line in /etc/passwd, /etc/group and
/etc/shadow and a home directory with the usual three files. Names the honeyfs
already knows keep their user number; the others get the next free ones in the
order of accounts.txt. The shadow line of every account carries the hash of its
password.

entrypoint.sh runs this before sync-fs.py builds the file tree, and
AccountList.add() calls appear() for an account added while cowrie runs.

Usage: python -m cowrie.core.account_files <honeyfs-dir>
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import sys
from pathlib import Path

NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}")
FIRST_UID = 1000
LAST_CHANGE = 19722  # days since 1970, like the other lines of the shadow file
SKELETON = Path("/etc/skel")  # the image's own
ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def sha512_crypt(password: str, salt: str) -> str:
    """crypt(3) $6$ with the default 5000 rounds, written from the
    description of the algorithm (Drepper, "Unix crypt using SHA-256 and
    SHA-512"); Python has no crypt module since 3.13."""
    key, salted = password.encode(), salt.encode()
    size = len(key)
    alternate = hashlib.sha512(key + salted + key).digest()
    first = key + salted + (alternate * (size // 64 + 1))[:size]
    bits = size
    while bits:
        first += alternate if bits & 1 else key
        bits >>= 1
    digest = hashlib.sha512(first).digest()
    p = (hashlib.sha512(key * size).digest() * (size // 64 + 1))[:size]
    s = hashlib.sha512(salted * (16 + digest[0])).digest()[: len(salted)]
    for turn in range(5000):
        step = p if turn & 1 else digest
        step += s if turn % 3 else b""
        step += p if turn % 7 else b""
        step += digest if turn & 1 else p
        digest = hashlib.sha512(step).digest()
    out = []
    a, b, c = 0, 21, 42
    for _ in range(21):
        value = digest[a] << 16 | digest[b] << 8 | digest[c]
        out += [ALPHABET[value >> shift & 63] for shift in (0, 6, 12, 18)]
        a, b, c = b + 1, c + 1, a + 1
    out += [ALPHABET[digest[63] >> shift & 63] for shift in (0, 6)]
    return f"$6${salt}${''.join(out)}"


def matches(line: str, password: str) -> bool:
    """Whether a shadow line already holds this password."""
    parts = line.split(":")[1].split("$")
    return len(parts) == 4 and sha512_crypt(password, parts[2]) == line.split(":")[1]


def new_salt() -> str:
    return "".join(ALPHABET[byte & 63] for byte in os.urandom(16))


def read(path: Path) -> list[str]:
    return path.read_text(encoding="ascii").splitlines()


def write(path: Path, lines: list[str]) -> None:
    """Replace the file in one step: a session may be reading it."""
    temporary = path.with_name(path.name + ".new")
    temporary.write_text("\n".join(lines) + "\n", encoding="ascii")
    temporary.replace(path)


def settle(accounts: dict[str, str], honeyfs: Path) -> list[str]:
    """Bring the three files and the homes in line; returns the new names."""
    etc = honeyfs / "etc"
    passwd, group, shadow = (read(etc / name) for name in ("passwd", "group", "shadow"))
    before = [list(lines) for lines in (passwd, group, shadow)]
    names = {line.split(":")[0] for line in passwd}
    groups = {line.split(":")[0] for line in group}
    used = {int(line.split(":")[index]) for line in passwd for index in (2, 3)}
    used |= {int(line.split(":")[2]) for line in group}
    added = []
    for user, password in accounts.items():
        if not NAME.fullmatch(user):
            continue
        if user not in names:
            if user in groups:
                continue  # a system group of that name: leave it alone
            uid = FIRST_UID
            while uid in used:
                uid += 1
            used.add(uid)
            passwd.append(f"{user}:x:{uid}:{uid}::/home/{user}:/bin/bash")
            group.append(f"{user}:x:{uid}:")
            names.add(user)
            added.append(user)
        place = next(
            (i for i, line in enumerate(shadow) if line.split(":")[0] == user), len(shadow)
        )
        if place == len(shadow) or not matches(shadow[place], password):
            hashed = sha512_crypt(password, new_salt())
            shadow[place : place + 1] = [f"{user}:{hashed}:{LAST_CHANGE}:0:99999:7:::"]
    for line in passwd:
        fields = line.split(":")
        home = honeyfs / fields[5].lstrip("/")
        if fields[0] in accounts and fields[5].startswith("/home/") and not home.exists():
            home.mkdir(parents=True)
            for file in sorted(SKELETON.glob(".*")):
                shutil.copyfile(file, home / file.name)
    for name, lines, old in zip(
        ("passwd", "group", "shadow"), (passwd, group, shadow), before, strict=True
    ):
        if lines != old:
            write(etc / name, lines)
    return added


def may_sign_in(user: str, honeyfs: Path) -> bool:
    """Whether an account of this name fits: a new name, or one with a shell."""
    if not NAME.fullmatch(user):
        return False
    for line in read(honeyfs / "etc/passwd"):
        fields = line.split(":")
        if fields[0] == user:
            return fields[6].endswith("sh")
    return all(line.split(":")[0] != user for line in read(honeyfs / "etc/group"))


def appear(user: str, password: str, honeyfs: Path) -> None:
    """The same for one account while cowrie runs: the files, then the file
    tree that all sessions share."""
    from cowrie.core.honeyfs import get_tree

    honeyfs = honeyfs.absolute()
    settle({user: password}, honeyfs)
    tree = get_tree()
    for name in ("passwd", "group", "shadow"):
        node = child(child(tree, "etc"), name)
        if node is not None:
            node[4] = (honeyfs / "etc" / name).stat().st_size
    homes, home = child(tree, "home"), honeyfs / "home" / user
    if homes is None or child(homes, user) is not None or not home.is_dir():
        return
    uid = next(
        int(x.split(":")[2]) for x in read(honeyfs / "etc/passwd") if x.split(":")[0] == user
    )
    when = homes[7][0][6] if homes[7] else homes[6]  # as old as the other homes
    files = [
        [f.name, 2, uid, uid, f.stat().st_size, 0o100644, when, None, None, str(f)]
        for f in sorted(home.iterdir())
    ]
    homes[7].append([user, 1, uid, uid, 4096, 0o40755, when, files, None, None])


def child(node: list | None, name: str) -> list | None:
    """An entry of a directory in cowrie's file tree (fields: see sync-fs.py)."""
    if node is None or not isinstance(node[7], list):
        return None
    return next((entry for entry in node[7] if entry[0] == name), None)


if __name__ == "__main__":
    from cowrie.core.account_auth import AccountList

    new = settle(AccountList().accounts, Path(sys.argv[1]))
    print(f"account_files: {len(new)} accounts added to the decoy's passwd")
