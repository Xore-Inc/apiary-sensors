#!/usr/bin/env python3
"""Install server_commands.py as cowrie.commands.server and add it to cowrie's
list of command modules. Also let which stop at the first hit: /bin is a link to
/usr/bin, and it named every program twice. Each anchor must match exactly once.

Usage: server_commands_patch.py <server_commands.py>
"""

import sys
from pathlib import Path

COMMANDS = Path("/cowrie/cowrie-git/src/cowrie/commands")
EDITS = {
    "__init__.py": ('    "scp",\n', '    "scp",\n    "server",\n'),
    "which.py": (
        "                    found = True\n",
        "                    found = True\n                    break\n",
    ),
}


def apply_patch(folder: Path, source: Path) -> str:
    for name, (old, new) in EDITS.items():
        text = (folder / name).read_text()
        if text.count(old) != 1:
            raise SystemExit(f"server_commands_patch: no single match for {old!r} in {name}")
        (folder / name).write_text(text.replace(old, new))
    (folder / "server.py").write_text(source.read_text())
    return f"server_commands_patch: added {folder / 'server.py'}"


if __name__ == "__main__":
    print(apply_patch(COMMANDS, Path(sys.argv[1])))
