#!/usr/bin/env python3
"""Share cowrie's file tree between the sessions until one of them writes.

That is how upstream means it, but with `contents_path` set, as here, every new
session copied the whole tree at once to note which files have a stored content.
With 64,000 entries that took 0.3 seconds for every login, and all other
visitors waited: cowrie has one thread. Now the shared tree learns it once, and
the copy for a session that writes is a plain one, six times faster.

What a session changes must stay its own. The rmdir command took the directory
out of the shared tree itself; it now asks the file system, which copies first.
And a file of the shared tree gets no stored content after the start.

Every anchor must match exactly once.
"""

from pathlib import Path

COWRIE = Path("/cowrie/cowrie-git/src/cowrie")

FS = [
    (
        "class HoneyPotFilesystem:\n",
        '''# APIARY: the shared tree that knows its stored contents (tree_patch.py)
_prepared: Node | None = None


def copy_tree(node: Node) -> Node:
    """A copy of the tree. Of a node only the list of a directory can change."""
    copied = node[:]
    if isinstance(copied[A_CONTENTS], list):
        copied[A_CONTENTS] = [copy_tree(entry) for entry in copied[A_CONTENTS]]
    return copied


class HoneyPotFilesystem:
''',
    ),
    (
        "        if contents_path:\n"
        "            try:\n"
        "                self.init_honeyfs(contents_path)\n",
        "        global _prepared\n"
        "        if contents_path and self.fs is not _prepared:\n"
        "            try:\n"
        "                self.init_honeyfs(contents_path)\n"
        "                _prepared = self.fs\n",
    ),
    (
        "            self.fs = copy.deepcopy(self.fs)\n",
        "            self.fs = copy_tree(self.fs)\n",
    ),
    (
        "        self._ensure_private_fs()\n        for path, _directories, filenames in os.walk(",
        "        for path, _directories, filenames in os.walk(",
    ),
    (
        "realfile: str) -> None:\n        if f is None:\n",
        "realfile: str) -> None:\n"
        "        if f is None or (self.fs is _prepared and not self._private_fs):\n",
    ),
    ("import copy\n", ""),
]
RMDIR = [
    (
        "                    directory.remove(i)\n",
        "                    self.fs.rmdir(pname)\n",
    ),
]


def apply_patch(target: Path, edits: list[tuple[str, str]]) -> str:
    text = target.read_text()
    for old, new in edits:
        found = text.count(old)
        if found != 1:
            raise SystemExit(f"tree_patch: expected 1 match in {target}, found {found}: {old!r}")
        text = text.replace(old, new)
    compile(text, str(target), "exec")
    target.write_text(text)
    return f"tree_patch: patched {target}"


if __name__ == "__main__":
    print(apply_patch(COWRIE / "shell/fs.py", FS))
    print(apply_patch(COWRIE / "commands/mkdir.py", RMDIR))
