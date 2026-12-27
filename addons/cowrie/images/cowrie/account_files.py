"""Make the accounts of accounts.txt exist in the decoy's fake file system.

An account that can sign in has a line in /etc/passwd, /etc/group and
/etc/shadow and a home directory with the usual three files. Names the honeyfs
already knows keep their user number; the others get the next free ones in the
order of accounts.txt. The shadow line of every account carries the hash of its
password.

entrypoint.sh runs this before sync-fs.py builds the file tree, and
AccountList.add() calls appear() for an account added while cowrie runs.

An account can also exist in one session only (session_accounts_patch.py):
join() puts it into the files and the tree that this session sees.

Usage: python -m cowrie.core.account_files <honeyfs-dir>
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import re
import shutil
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cowrie.shell.fs import HoneyPotFilesystem

NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}")
SHADOW = re.compile(r"\$6\$[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}")
FIRST_UID = 1000
SET_UP = time.mktime((2024, 6, 30, 3, 12, 0, 0, 0, 0))  # CTIME of sync-fs.py
LAST_CHANGE = 19722  # days since 1970, like the other lines of the shadow file
SKELETON = Path("/etc/skel")  # the image's own
ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def sha512_crypt(password: str, salt: str) -> str:
    """The system's own crypt(3); Python has had no crypt module since 3.13."""
    library = ctypes.CDLL(ctypes.util.find_library("crypt") or "libcrypt.so.1")
    library.crypt.restype = ctypes.c_char_p
    hashed: bytes | None = library.crypt(password.encode(), f"$6${salt}".encode())
    if hashed is None:
        raise ValueError("crypt(3) made no hash")
    return hashed.decode()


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
    # New accounts get root's shell; the usual three files belong to bash.
    shell = next((x.split(":")[6] for x in passwd if x.startswith("root:")), "/bin/bash")
    skeleton = sorted(SKELETON.glob(".*")) if shell == "/bin/bash" else []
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
            passwd.append(f"{user}:x:{uid}:{uid}::/home/{user}:{shell}")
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
            for file in skeleton:
                shutil.copyfile(file, home / file.name)
                os.utime(home / file.name, (SET_UP, SET_UP))
            os.utime(home, (SET_UP, SET_UP))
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
    files = [
        [f.name, 2, uid, uid, f.stat().st_size, 0o100644, SET_UP, None, None, str(f)]
        for f in sorted(home.iterdir())
    ]
    homes[7].append([user, 1, uid, uid, 4096, 0o40755, SET_UP, files, None, None])


class SignIn(bytes):
    """The name somebody signed in with, and the accounts of that session."""

    names: tuple[tuple[str, str], ...] = ()

    @classmethod
    def of(cls, user: bytes, names: list[tuple[str, str]]) -> SignIn:
        name = cls(user)
        name.names = tuple(names)
        return name


def session_lines(names: tuple[tuple[str, str], ...], honeyfs: Path) -> dict[str, list[str]]:
    """passwd, group and shadow with the accounts of one session. A name the
    decoy already has keeps its line and gets the hash of the session."""
    files = {name: read(honeyfs / "etc" / name) for name in ("passwd", "group", "shadow")}
    have = {line.split(":")[0] for line in files["passwd"]}
    used = {int(line.split(":")[i]) for line in files["passwd"] for i in (2, 3)}
    used |= {int(line.split(":")[2]) for line in files["group"]}
    shell = next((x.split(":")[6] for x in files["passwd"] if x.startswith("root:")), "/bin/bash")
    uid = FIRST_UID
    for user, shadow in names:
        if not NAME.fullmatch(user) or not SHADOW.fullmatch(shadow):
            continue
        if user not in have:
            while uid in used:
                uid += 1
            used.add(uid)
            files["passwd"].append(f"{user}:x:{uid}:{uid}::/home/{user}:{shell}")
            files["group"].append(f"{user}:x:{uid}:")
            have.add(user)
        line = f"{user}:{shadow}:{LAST_CHANGE}:0:99999:7:::"
        for i, old in enumerate(files["shadow"]):
            if old.split(":")[0] == user:
                files["shadow"][i] = line
                break
        else:
            files["shadow"].append(line)
    return files


def session_entry(user: str, lines: dict[str, list[str]]) -> dict[str, str | int]:
    """The passwd line of one account, in the form of cowrie's own pwd module."""
    for line in lines["passwd"]:
        f = line.split(":")
        if f[0] == user:
            return {
                "pw_name": f[0],
                "pw_passwd": f[1],
                "pw_uid": int(f[2]),
                "pw_gid": int(f[3]),
                "pw_gecos": f[4],
                "pw_dir": f[5],
                "pw_shell": f[6],
            }
    raise KeyError(user)


def own_directory(node: list, name: str) -> list | None:
    """Replace a directory in the tree of a session by a copy whose list can
    change. Its entries stay those of the shared tree."""
    old = child(node, name)
    if old is None or old[1] != 1:
        return None
    new = [*old[:7], list(old[7]), *old[8:]]
    node[7][node[7].index(old)] = new
    return new


def join(fs: HoneyPotFilesystem, lines: dict[str, list[str]], honeyfs: Path) -> None:
    """Show these files, and a home for every new account, in one session. Only
    the few nodes on the way are copied; the shared tree stays as it is."""
    root = [*fs.fs[:7], list(fs.fs[7]), *fs.fs[8:]]
    etc, homes = own_directory(root, "etc"), own_directory(root, "home")
    if etc is None:
        return
    for name, text in lines.items():
        old = child(etc, name)
        if old is not None:
            data = ("\n".join(text) + "\n").encode()
            etc[7][etc[7].index(old)] = [*old[:4], len(data), *old[5:7], data, *old[8:9], None]
    before = {line.split(":")[0] for line in read(honeyfs / "etc/passwd")}
    for line in lines["passwd"]:
        user, _, uid, gid = line.split(":")[:4]
        if user in before or homes is None or child(homes, user) is not None:
            continue
        files = [
            [f.name, 2, int(uid), int(gid), f.stat().st_size, 0o100644, SET_UP, f.read_bytes()]
            + [None, None]
            for f in (sorted(SKELETON.glob(".*")) if line.endswith("/bin/bash") else [])
        ]
        homes[7].append([user, 1, int(uid), int(gid), 4096, 0o40755, SET_UP, files, None, None])
    fs.fs, fs.accounts = root, lines


def child(node: list | None, name: str) -> list | None:
    """An entry of a directory in cowrie's file tree (fields: see sync-fs.py)."""
    if node is None or not isinstance(node[7], list):
        return None
    return next((entry for entry in node[7] if entry[0] == name), None)


if __name__ == "__main__":
    from cowrie.core.account_auth import AccountList

    new = settle(AccountList().accounts, Path(sys.argv[1]))
    print(f"account_files: {len(new)} accounts added to the decoy's passwd")
