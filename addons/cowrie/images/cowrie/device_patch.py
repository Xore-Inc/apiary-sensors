#!/usr/bin/env python3
"""Install device.py as cowrie.shell.device and ask it where cowrie assumes a
server with bash. Without `[shell] small_device` nothing changes.

Every anchor must match exactly once.
Usage: device_patch.py <device.py>
"""

import sys
from pathlib import Path

SRC = Path("/cowrie/cowrie-git/src/cowrie")
SHELL_VARIABLE = ('"SHELL": "/bin/bash",', '"SHELL": device.login_shell(),')

# file below src -> [(old, new)]
EDITS: dict[str, list[tuple[str, str]]] = {
    "shell/honeypot.py": [
        ("from cowrie.shell import fs\n", "from cowrie.shell import device, fs\n"),
        (
            '            self.name = "-bash" if interactive else "bash"\n',
            '            self.name = ("-" if interactive else "") + device.shell_name()\n',
        ),
        (
            '        return f"{self.error_prefix()}{cmd}: command not found\\n"\n',
            "        return device.not_found(self.error_prefix(), cmd)\n",
        ),
    ],
    "shell/protocol.py": [
        (
            "from cowrie.shell import command, honeypot, procfs",
            "from cowrie.shell import command, device, honeypot, procfs",
        ),
        ('        shell.name = "-bash"\n', '        shell.name = f"-{device.shell_name()}"\n'),
        (
            "    def getCommand(self, cmd, paths, cwd):\n",
            "    def getCommand(self, cmd, paths, cwd):\n"
            "        return device.command(self, cmd, paths, cwd)\n"
            "\n"
            "    def server_command(self, cmd, paths, cwd):\n",
        ),
        (
            "        return float(self.getProtoTransport().factory.starttime) - boot_offset()\n",
            "        return device.boot_time() or (\n"
            "            float(self.getProtoTransport().factory.starttime) - boot_offset()\n"
            "        )\n",
        ),
    ],
    "shell/session.py": [
        ("from cowrie.shell import protocol\n", "from cowrie.shell import device, protocol\n"),
        SHELL_VARIABLE,
        (
            "        self.server.initFileSystem(self.avatar.home)\n",
            "        device.environment(self.environ)\n"
            "        self.server.initFileSystem(self.avatar.home)\n",
        ),
    ],
    "shell/telnet.py": [
        ("from cowrie.shell import pwd\n", "from cowrie.shell import device, pwd\n"),
        SHELL_VARIABLE,
        (
            "        self.server.initFileSystem(self.home)\n",
            "        device.environment(self.environ)\n"
            "        self.server.initFileSystem(self.home)\n",
        ),
    ],
    "telnet/userauth.py": [
        (
            "from cowrie.core.credentials import UsernamePasswordIP\n",
            "from cowrie.core.credentials import UsernamePasswordIP\nfrom cowrie.shell import device\n",
        ),
        ('    loginPrompt = b"login: "\n', "    loginPrompt = device.login_prompt()\n"),
    ],
    "commands/uptime.py": [
        (
            "from cowrie.core import utils\n",
            "from cowrie.core import utils\nfrom cowrie.shell import device\n",
        ),
        (
            "    def call(self) -> None:\n",
            "    def call(self) -> None:\n"
            "        if device.small():\n"
            "            self.write(device.uptime_line(self.protocol.uptime()))\n"
            "            return\n",
        ),
    ],
    "core/config.py": [
        # Another machine: its folder's settings and not one of the image's.
        (
            "    config_files = [\n",
            '    if folder := environ.get("COWRIE_DEVICE_DIR"):\n'
            '        return [f"{folder}/cowrie.cfg"]\n'
            "    config_files = [\n",
        ),
    ],
    "commands/base.py": [
        (
            "from cowrie.shell.command import HoneyPotCommand\n",
            "from cowrie.shell import device\nfrom cowrie.shell.command import HoneyPotCommand\n",
        ),
        (
            "class Command_help(HoneyPotCommand):\n    def call(self) -> None:\n",
            "class Command_help(HoneyPotCommand):\n    def call(self) -> None:\n"
            "        if device.small():\n"
            "            self.write(device.ash_help())\n"
            "            return\n",
        ),
    ],
    "commands/busybox.py": [
        (
            "from cowrie.shell.command import HoneyPotCommand\n",
            "from cowrie.shell import device\nfrom cowrie.shell.command import HoneyPotCommand\n",
        ),
        (
            "        for ln in busybox_help:\n",
            "        for ln in device.busybox_help(self.fs, busybox_help):\n",
        ),
    ],
}


def apply_patch(src: Path, source: Path) -> str:
    """Apply every edit below `src`; nothing is written unless all anchors match."""
    patched: dict[Path, str] = {}
    for name, edits in EDITS.items():
        target = src / name
        text = target.read_text()
        for old, new in edits:
            found = text.count(old)
            if found != 1:
                raise SystemExit(
                    f"device_patch: expected 1 match in {target}, found {found}: {old!r}"
                )
            text = text.replace(old, new)
        patched[target] = text
    for target, text in patched.items():
        compile(text, str(target), "exec")
        target.write_text(text)
    (src / "shell/device.py").write_text(source.read_text())
    return f"device_patch: patched {len(patched)} files below {src}"


if __name__ == "__main__":
    print(apply_patch(SRC, Path(sys.argv[1])))
