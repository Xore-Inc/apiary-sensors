"""A small device instead of a server: one BusyBox that is every command.

Off unless the configuration says `[shell] small_device = true`. Then a command
exists only if its file is in the decoy's tree, errors read as from BusyBox's
shell, and busybox lists the applets that the tree links to it. What the device
is (files, texts, versions, processor) is the installation's own description;
see "Another machine from the same image" in the add-on's README.

Installed as cowrie.shell.device by device_patch.py.
"""

from __future__ import annotations

from typing import Any

from cowrie.core.config import CowrieConfig

FOLDERS = ("/bin", "/sbin", "/usr/bin", "/usr/sbin")
# Words BusyBox's shell knows without a file.
ASH_WORDS = frozenset(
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


def missing(protocol: Any, command: str, paths: list[str], cwd: str) -> bool:
    """Whether this device does not have a command that cowrie could play."""
    if not small():
        return False
    fs = protocol.fs
    if "/" in command:
        return not fs.exists(fs.resolve_path(command, cwd))
    if command in ASH_WORDS:
        return False
    return not any(fs.exists(f"{fs.resolve_path(path, cwd)}/{command}") for path in paths if path)


def stored_answer(protocol: Any, command: str, paths: list[str], cwd: str) -> bytes | None:
    """On a small device a stored answer comes before what cowrie plays."""
    if not small() or not command.strip():
        return None
    fs = protocol.fs
    files = [command] if "/" in command else [f"{path}/{command}" for path in paths if path]
    for file in files:
        path = fs.resolve_path(file, cwd)
        if fs.exists(path):
            answer: bytes | None = protocol._text_command_output(path)
            return answer
    return None


def not_found(prefix: str, command: str) -> str:
    return f"{prefix}{command}: {'' if small() else 'command '}not found\n"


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
