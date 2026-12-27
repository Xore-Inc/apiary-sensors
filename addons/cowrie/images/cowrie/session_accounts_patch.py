#!/usr/bin/env python3
"""Accounts that exist in one session only, and more fields on a login event.

The rules of an installation (`decide()` in login_policy.py, see
account_auth.py) can name the accounts a session has. The session then finds
them in its own /etc/passwd, /etc/group and /etc/shadow, with a home directory
and one user number everywhere: in `id`, `ls -l`, `su` and over SFTP. Without
such rules nothing changes.

Upstream knew a name without a line in passwd only as user 1001 (Telnet) or a
drawn number (SSH), and `cat /etc/passwd` did not show it.

Runs after tree_patch.py. Every anchor must match exactly the given number of
times.
"""

from pathlib import Path

COWRIE = Path("/cowrie/cowrie-git/src/cowrie")

EDITS: dict[str, list[tuple[str, str, int]]] = {
    "core/checkers.py": [
        ("from cowrie.core import auth\n", "from cowrie.core import account_files, auth\n", 1),
        (
            "            if self.checkUserPass(\n                credentials.username,\n",
            "            name = self.checkUserPass(\n                credentials.username,\n",
            1,
        ),
        (
            "                credentials.events,\n            ):\n"
            "                return defer.succeed(credentials.username)\n",
            "                credentials.events,\n            )\n"
            "            if name is not None:\n"
            "                return defer.succeed(name)\n",
            1,
        ),
        (
            "            if self.checkUserPass(username, response, ip, events):\n"
            "                return defer.succeed(username)\n",
            "            name = self.checkUserPass(username, response, ip, events)\n"
            "            if name is not None:\n"
            "                return defer.succeed(name)\n",
            1,
        ),
        (
            "        events: EventLog | None,\n    ) -> bool:\n",
            "        events: EventLog | None,\n    ) -> account_files.SignIn | None:\n",
            1,
        ),
        (
            "                    password=escape_nonprintable(thepassword),\n                )\n"
            "            return True\n",
            "                    password=escape_nonprintable(thepassword),\n"
            '                    **getattr(theauth, "record", {}),\n                )\n'
            "            return account_files.SignIn.of(\n"
            '                theusername, getattr(theauth, "names", [])\n            )\n',
            1,
        ),
        (
            "                password=escape_nonprintable(thepassword),\n            )\n"
            "        return False\n",
            "                password=escape_nonprintable(thepassword),\n"
            '                **getattr(theauth, "record", {}),\n            )\n'
            "        return None\n",
            1,
        ),
    ],
    "shell/server.py": [
        ("import random\n", "import random\nfrom pathlib import Path\n", 1),
        (
            "from cowrie.core.artifact import store_by_hash\n",
            "from cowrie.core import account_files\nfrom cowrie.core.artifact import store_by_hash\n",
            1,
        ),
        (
            "        self.process = None\n        self.hostname: str",
            "        self.process = None\n"
            "        self.accounts: dict[str, list[str]] | None = None\n"
            "        self.hostname: str",
            1,
        ),
        (
            "    def initFileSystem(self, home: str) -> None:\n",
            "    def account(self, name: bytes) -> dict[str, str | int]:\n"
            '        """The passwd entry of somebody who signed in with accounts of the\n'
            '        session; KeyError without one."""\n'
            '        names = getattr(name, "names", ())\n'
            "        if not names:\n"
            "            raise KeyError(name)\n"
            '        honeyfs = Path(CowrieConfig.get("honeypot", "contents_path"))\n'
            "        self.accounts = account_files.session_lines(names, honeyfs)\n"
            '        return account_files.session_entry(name.decode("utf-8"), self.accounts)\n\n'
            "    def initFileSystem(self, home: str) -> None:\n",
            1,
        ),
        (
            "        self.fs = fs.HoneyPotFilesystem(self.arch, home)\n",
            "        self.fs = fs.HoneyPotFilesystem(self.arch, home)\n"
            "        if self.accounts is not None:\n"
            '            honeyfs = Path(CowrieConfig.get("honeypot", "contents_path"))\n'
            "            account_files.join(self.fs, self.accounts, honeyfs)\n",
            1,
        ),
    ],
    "shell/avatar.py": [
        (
            "            pwentry = pwd.Passwd().getpwnam(self.username)\n",
            "            try:\n"
            "                pwentry = server.account(username)\n"
            "            except KeyError:\n"
            "                pwentry = pwd.Passwd().getpwnam(self.username)\n",
            1,
        ),
    ],
    "shell/telnet.py": [
        (
            "            pwentry = pwd.Passwd().getpwnam(self.username)\n",
            "            try:\n"
            "                pwentry = server.account(username)\n"
            "            except KeyError:\n"
            "                pwentry = pwd.Passwd().getpwnam(self.username)\n",
            1,
        ),
    ],
    # The accounts of the session, where a command or SFTP asks for a user.
    "shell/pwd.py": [
        (
            "    def __init__(self) -> None:\n        self.passwd = []\n        self.load()\n",
            "    def __init__(self, lines: dict[str, list[str]] | None = None) -> None:\n"
            "        self.passwd = []\n"
            '        self.lines = lines["passwd"] if lines else None\n'
            "        self.load()\n",
            1,
        ),
        (
            '            raw = read_honeyfs_bytes("etc/passwd").decode("ascii")\n',
            "            raw = (\n"
            '                "\\n".join(self.lines)\n'
            "                if self.lines\n"
            '                else read_honeyfs_bytes("etc/passwd").decode("ascii")\n'
            "            )\n",
            1,
        ),
        (
            "    def __init__(self) -> None:\n        self.group = []\n        self.load()\n",
            "    def __init__(self, lines: dict[str, list[str]] | None = None) -> None:\n"
            "        self.group = []\n"
            '        self.lines = lines["group"] if lines else None\n'
            "        self.load()\n",
            1,
        ),
        (
            '            raw = read_honeyfs_bytes("etc/group").decode("ascii")\n',
            "            raw = (\n"
            '                "\\n".join(self.lines)\n'
            "                if self.lines\n"
            '                else read_honeyfs_bytes("etc/group").decode("ascii")\n'
            "            )\n",
            1,
        ),
    ],
    "commands/ls.py": [
        ("Passwd().getpwuid(uid)", "Passwd(self.protocol.fs.accounts).getpwuid(uid)", 1),
        ("Group().getgrgid(gid)", "Group(self.protocol.fs.accounts).getgrgid(gid)", 1),
    ],
    "commands/su.py": [
        (
            "pwd.Passwd().getpwnam(target_user)",
            "pwd.Passwd(self.protocol.fs.accounts).getpwnam(target_user)",
            1,
        ),
    ],
    "shell/filetransfer.py": [
        ("pwd.Passwd()", "pwd.Passwd(self.server.fs.accounts)", 3),
        ("pwd.Group()", "pwd.Group(self.server.fs.accounts)", 3),
    ],
    "shell/fs.py": [
        (
            "        self._private_fs: bool = False\n",
            "        self._private_fs: bool = False\n"
            "        # passwd, group and shadow of a session with accounts of its own.\n"
            "        self.accounts: dict[str, list[str]] | None = None\n",
            1,
        ),
        # A session with accounts of its own still shares the other files.
        (
            "if f is None or (self.fs is _prepared and not self._private_fs):",
            "if f is None or (_prepared is not None and not self._private_fs):",
            1,
        ),
    ],
}


def apply_patch(root: Path, name: str, edits: list[tuple[str, str, int]]) -> str:
    target = root / name
    text = target.read_text()
    for old, new, times in edits:
        found = text.count(old)
        if found != times:
            raise SystemExit(
                f"session_accounts_patch: expected {times} matches in {target}, found {found}: {old!r}"
            )
        text = text.replace(old, new)
    compile(text, str(target), "exec")
    target.write_text(text)
    return f"session_accounts_patch: patched {target}"


if __name__ == "__main__":
    for file, changes in EDITS.items():
        print(apply_patch(COWRIE, file, changes))
