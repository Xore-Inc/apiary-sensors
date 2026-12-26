"""A small device instead of a server: one BusyBox that is every command.

Off unless the configuration says `[shell] small_device = true`. Then a command
exists only if its file is in the decoy's tree, errors and usage read as from
BusyBox, and busybox lists the applets that the tree links to it. What the device
is (files, texts, versions, processor) is the installation's own description;
see "Another machine from the same image" in the add-on's README.

Installed as cowrie.shell.device by device_patch.py.
"""

from __future__ import annotations

import copy
import random
import time
from pathlib import Path
from typing import Any

from cowrie.core.config import CowrieConfig
from cowrie.core.honeyfs import get_tree

FOLDERS = ("/bin", "/sbin", "/usr/bin", "/usr/sbin")
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
# Words BusyBox's shell knows without a file, in the order its help names them.
ASH_WORDS = (
    ". : [ [[ alias bg break cd chdir command continue echo eval exec exit export "
    "false fg getopts hash help history jobs kill let local printf pwd read "
    "readonly return set shift source test times trap true type ulimit umask "
    "unalias unset wait".split()
)


def small() -> bool:
    return CowrieConfig.getboolean("shell", "small_device", fallback=False)


def login_shell() -> str:
    return CowrieConfig.get("shell", "login_shell", fallback="/bin/bash")


def shell_name() -> str:
    return login_shell().rsplit("/", 1)[-1]


def login_prompt() -> bytes:
    """telnetd's login program names the machine: "gateway login: "."""
    name = CowrieConfig.get("honeypot", "hostname", fallback="")
    return f"{name} login: ".encode() if small() else b"login: "


def environment(environ: dict[str, str]) -> None:
    """The variables a sign-in gives on a small device."""
    if small():
        environ.pop("TMOUT", None)
        environ["PATH"] = PATH


def command(protocol: Any, cmd: str, paths: list[str], cwd: str) -> Any:
    """What a command line's first word starts; `server_command` is cowrie's own lookup."""
    if not small() or not cmd.strip() or cmd in ASH_WORDS:
        return protocol.server_command(cmd, paths, cwd)
    fs = protocol.fs
    files = [cmd] if "/" in cmd else [f"{path}/{cmd}" for path in paths if path]
    path = next((p for p in (fs.resolve_path(file, cwd) for file in files) if fs.exists(p)), None)
    if path is None:
        return None
    if fs.isdir(path):
        return protocol.server_command(cmd, paths, cwd)
    if made_by_visitor(fs, path):
        # Its name says nothing: it is what its rights and contents are.
        return protocol.scriptcmd(path, cmd if "/" in cmd else path)
    answer = protocol._text_command_output(path)
    if answer is not None:
        return protocol.txtcmd(answer)
    played = protocol.server_command(cmd, paths, cwd)
    return played and with_usage(played, fs, path)


def made_by_visitor(fs: Any, path: str) -> bool:
    """Whether a file is not one of the tree that all sessions start with."""
    installed = get_tree()
    if fs.fs is installed:
        return False
    first = copy.copy(fs)
    first.fs = installed
    return first.getfile(path) is None


def with_usage(played: Any, fs: Any, path: str) -> Any:
    """The same command, but --help and --version answer as this device's program."""
    name = path.rsplit("/", 1)[-1]
    if name == "busybox":
        return played

    class Played(played):  # type: ignore[misc, valid-type]
        def start(self) -> None:
            asked = next((x for x in self.args if x in ("--help", "--version")), None)
            if asked is None:
                super().start()
                return
            self.errorWrite(usage(fs, path, name, asked))
            self.exit(0 if asked == "--help" else 1)

    Played.__name__ = played.__name__
    return Played


def usage(fs: Any, path: str, name: str, asked: str) -> str:
    """The text of `usage/<name>` in the stored answers, or BusyBox's for an applet without one."""
    node = fs.getfile(path, follow_symlinks=False)
    applet = bool(node and node[8] and node[8].rsplit("/", 1)[-1] == "busybox")
    stored = Path(CowrieConfig.get("honeypot", "txtcmds_path", fallback="")) / "usage" / name
    text = stored.read_text() if stored.is_file() else ""
    if not applet:
        return f"{name}: unrecognized option: {asked[2:]}\n{text}"
    refused = f"{name}: unrecognized option '{asked}'\n"
    version = CowrieConfig.get("shell", "busybox_version", fallback="")
    head = f"BusyBox {version} multi-call binary.\n\n"
    return (refused if asked != "--help" else "") + head + (text or "No help available\n")


def ash_help() -> str:
    lines, line = [], ""
    for word in ASH_WORDS:
        line += ("\t" if not line else " ") + word
        if len(line) > 60:
            lines.append(line)
            line = ""
    return "\n".join(["Built-in commands:", "------------------", *lines, line, "", ""])


def not_found(prefix: str, command: str) -> str:
    return f"{prefix}{command}: {'' if small() else 'command '}not found\n"


def boot_time() -> float:
    """When the device started, from `[shell] boot_time` in seconds since 1970, or 0.

    cowrie draws a new time at every start of its own; a device keeps its."""
    return CowrieConfig.getfloat("shell", "boot_time", fallback=0.0)


def uptime_line(seconds: float) -> str:
    """The line of BusyBox's uptime, which counts no users."""
    days, minutes = divmod(int(seconds) // 60, 24 * 60)
    hours, minutes = divmod(minutes, 60)
    text = f"{days} day{'' if days == 1 else 's'}, " if days else ""
    text += f"{hours:2d}:{minutes:02d}" if hours else f"{minutes} min"
    idle = random.Random(int(time.time()) // 300)  # noqa: S311 - an idle device's load
    load = ", ".join(f"{idle.uniform(0, 0.25):.2f}" for _ in range(3))
    return f" {time.strftime('%H:%M:%S')} up {text},  load average: {load}\n"


def busybox_help(fs: Any, default: list[str]) -> list[str]:
    """The usage text with this device's version and applets."""
    version = CowrieConfig.get("shell", "busybox_version", fallback="")
    if not version:
        return default
    names = set()
    for folder in FOLDERS:
        if fs.isdir(folder):
            for name in fs.listdir(folder):
                node = fs.getfile(f"{folder}/{name}", follow_symlinks=False)
                if node and node[8] and node[8].rsplit("/", 1)[-1] == "busybox":
                    names.add(name)
    lines, line = [], "\t"
    for name in sorted(names):
        if len(line) + len(name) > 70:
            lines.append(line.rstrip())
            line = "\t"
        line += f"{name}, "
    first = default.index("Usage: busybox [function] [arguments]...")
    last = next(i for i, text in enumerate(default) if text.startswith("Currently defined"))
    return [
        f"BusyBox {version} multi-call binary.",
        "",
        *default[first : last + 1],
        *lines,
        line.rstrip(", "),
    ]
