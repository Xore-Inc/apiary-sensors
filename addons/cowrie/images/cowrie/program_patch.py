#!/usr/bin/env python3
"""Install program.py as cowrie.shell.program and ask it when a visitor starts a
file by its path. Scripts and files that are no programs go the old way.

The anchor must match exactly once.
Usage: program_patch.py <program.py>
"""

import sys
from pathlib import Path

SHELL = Path("/cowrie/cowrie-git/src/cowrie/shell")

EDITS = [
    (
        "                    self.exit_code = 126\n"
        "                    return\n"
        "                run_script_file(\n",
        """                    self.exit_code = 126
                    return
                if self.fs.isfile(path):
                    contents = program.beginning(self.fs, path)
                    if contents.startswith(b"\\x7fELF"):
                        # APIARY: judged by its header, never run (program.py)
                        outcome = program.start(
                            contents,
                            read_data_bytes("arch", self.protocol.user.server.arch),
                            self.fs.exists,
                        )
                        if outcome == program.STARTS:
                            self.exit_code = 0
                            return
                        if outcome == program.NO_LOADER:
                            self.errorWrite(f"{prefix}{name}: No such file or directory\\n")
                            self.exit_code = 127
                            return
                run_script_file(
""",
    ),
    (
        "from cowrie.shell import command, honeypot, procfs\n",
        "from cowrie.shell import command, honeypot, procfs, program\n",
    ),
]


def apply_patch(shell: Path, source: Path) -> str:
    target = shell / "protocol.py"
    text = target.read_text()
    for old, new in EDITS:
        found = text.count(old)
        if found != 1:
            raise SystemExit(f"program_patch: expected 1 match in {target}, found {found}: {old!r}")
        text = text.replace(old, new)
    compile(text, str(target), "exec")
    target.write_text(text)
    (shell / "program.py").write_text(source.read_text())
    return f"program_patch: patched {target}"


if __name__ == "__main__":
    print(apply_patch(SHELL, Path(sys.argv[1])))
