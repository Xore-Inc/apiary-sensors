#!/usr/bin/env python3
"""Refuse to start another machine that is not complete and separate.

entrypoint.sh calls this before it writes anything when COWRIE_DEVICE_DIR is
set. A decoy that mixes two machines, or shows the sample server of this public
repository in the place of another machine, gives itself away; not starting is
better. What the folder holds: "Another machine from the same image" in the
add-on's README.

Usage: device-check.py <folder> <honeyfs> <tree folder> <state folder>
Exits 78 with every reason, else prints the machine's name.
"""

import configparser
import os
import pickle
import stat
import sys

FILES = (
    "cowrie.cfg",
    "accounts.dist",
    "fs.pickle.dist",
    "honeyfs.dist/etc/passwd",
    "honeyfs.dist/etc/group",
    "honeyfs.dist/etc/shadow",
)
# The image's own settings are not read for another machine. These have a
# default in cowrie that would show, or without them nothing is recorded.
SETTINGS = {
    "honeypot": "hostname sensor_name internet_facing_ip auth_class contents_path txtcmds_path",
    "shell": "filesystem arch kernel_version kernel_build_string hardware_platform operating_system "
    "boot_time",
    "ssh": "enabled",
    "telnet": "enabled listen_endpoints",
    "output_jsonlog": "enabled logfile",
}
# entrypoint.sh fills these places and the stack mounts the state folder. cowrie reads where the
# settings point: elsewhere it shows its own server's answers or the container's files.
BASE = "/cowrie/cowrie-git/"
PLACES = {
    ("honeypot", "contents_path"): "honeyfs",
    ("honeypot", "txtcmds_path"): "txtcmds",
    ("shell", "filesystem"): "share/cowrie/fs.pickle",
    # cowrie's own defaults, so they may be left out.
    ("honeypot", "state_path"): "var/lib/cowrie",
    ("honeypot", "download_path"): "${honeypot:state_path}/downloads",
    ("honeypot", "ttylog_path"): "${honeypot:state_path}/tty",
}
# The health check asks the first port, the relay's visitors arrive at the second.
TELNET = {"tcp:2223:interface=0.0.0.0", "haproxy:tcp:2225:interface=0.0.0.0"}
# Commands that describe the machine: cowrie's own answers are a server's.
DESCRIBE = "df dmesg ifconfig ip last lspci mount netstat ps route ss w who".split()
LOGS = "var/log/cowrie"  # cowrie's own default, where the stack mounts the log folder
FOLDERS = ("bin", "sbin", "usr/bin", "usr/sbin")
NAME, TYPE, MODE, CONTENTS, REAL = 0, 1, 5, 7, 9  # fields of cowrie's tree
FOLDER = 1


class PlainTree(pickle.Unpickler):
    """cowrie's tree is lists, numbers and texts. Anything else could run code when cowrie
    loads the same file, so it ends the start here."""

    def find_class(self, module: str, name: str) -> object:
        raise pickle.UnpicklingError(f"holds {module}.{name}, which is no part of a file tree")


def foreign(path: str) -> list[str]:
    """What is wrong with who owns an entry and what it is."""
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode):
        return [f"{path} is a link; links belong in the tree file"]
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
        return [f"{path} is neither a file nor a folder"]
    if info.st_uid != 0 or info.st_mode & 0o022:
        return [f"{path} is not only root's to write"]
    return []


def entries(folder: str) -> list[str]:
    found = [folder]
    for place, folders, files in os.walk(folder):
        found += [os.path.join(place, name) for name in (*folders, *files)]
    return found


def settings_problems(path: str) -> tuple[str, list[str]]:
    settings = configparser.ConfigParser(interpolation=None)
    try:
        with open(path, encoding="utf-8") as file:
            settings.read_file(file)
    except (configparser.Error, UnicodeDecodeError) as error:
        return "", [f"cowrie.cfg: {error}"]
    problems = [
        f"cowrie.cfg does not set [{section}] {option}"
        for section, options in SETTINGS.items()
        for option in options.split()
        if not settings.get(section, option, fallback="").strip()
    ]
    for (section, option), place in PLACES.items():
        value = settings.get(section, option, fallback="").strip()
        if value and value.removeprefix(BASE) != place:
            problems.append(f"cowrie.cfg: [{section}] {option} is not {place}")
    on = settings.get("telnet", "enabled", fallback="").strip().lower() == "true"
    if not on or set(settings.get("telnet", "listen_endpoints", fallback="").split()) != TELNET:
        problems.append(f"cowrie.cfg: [telnet] does not listen on {' '.join(sorted(TELNET))}")
    if settings.get("honeypot", "auth_class", fallback="") != "AccountList":
        problems.append("cowrie.cfg: [honeypot] auth_class is not AccountList")
    # The platform reads this one file; another place would lose every event without a word.
    log = settings.get("output_jsonlog", "logfile", fallback="")
    log = log.replace("${honeypot:log_path}", settings.get("honeypot", "log_path", fallback=LOGS))
    writes = settings.get("output_jsonlog", "enabled", fallback="").strip().lower() == "true"
    if log != f"{LOGS}/cowrie.json" or not writes:
        problems.append(f"cowrie.cfg does not write its events to {LOGS}/cowrie.json")
    if settings.get("ssh", "enabled", fallback="").strip().lower() != "false" and not settings.get(
        "ssh", "version", fallback=""
    ):
        problems.append("cowrie.cfg does not set [ssh] version")
    return settings.get("honeypot", "hostname", fallback="").strip(), problems


def child(node: list, path: str) -> list | None:
    for part in path.split("/"):
        node = next((x for x in node[CONTENTS] or [] if x[NAME] == part), None)
        if node is None:
            return None
    return node


def tree_problems(folder: str) -> list[str]:
    try:
        with open(os.path.join(folder, "fs.pickle.dist"), "rb") as file:
            root = PlainTree(file).load()
        if root[TYPE] != FOLDER or not root[CONTENTS]:
            return ["fs.pickle.dist holds no tree"]
        problems, nodes, seen = [], [root], set()
        while nodes:
            node = nodes.pop()
            # In itself or in two folders: cowrie would never come to an end, or change both.
            if id(node) in seen:
                return [f"fs.pickle.dist: {node[NAME]} is in the tree twice"]
            seen.add(id(node))
            contents = node[CONTENTS]
            if not isinstance(contents, list) and (node[TYPE] == FOLDER or contents is not None):
                return [f"fs.pickle.dist: the contents of {node[NAME]} are not a list"]
            nodes += contents or []
            if len(node) > REAL and node[REAL]:
                problems.append(f"fs.pickle.dist: {node[NAME]} points to a file of the container")
        for place in FOLDERS:
            for name in DESCRIBE:
                answer = os.path.join(folder, "txtcmds.dist", place, name)
                if child(root, f"{place}/{name}") and not os.path.isfile(answer):
                    problems.append(f"no stored answer for /{place}/{name}")
    except Exception as error:
        return [f"fs.pickle.dist: {error!r}"]
    return problems


def problems_of(folder: str, honeyfs: str, tree: str, state: str) -> tuple[str, list[str]]:
    problems = [
        f"{file} is missing or empty"
        for file in FILES
        if not os.path.isfile(os.path.join(folder, file))
        or not os.path.getsize(os.path.join(folder, file))
    ]
    if not os.path.isdir(os.path.join(folder, "txtcmds.dist")):
        problems.append("txtcmds.dist is missing")
    if problems:
        return "", problems
    # Before anything of the folder is loaded.
    problems = [problem for path in entries(folder) for problem in foreign(path)]
    if problems:
        return "", problems
    name, problems = settings_problems(os.path.join(folder, "cowrie.cfg"))
    # cowrie takes COWRIE_<SECTION>_<OPTION> before its settings file.
    problems += [
        f"the environment sets {key}; settings come from cowrie.cfg"
        for key in sorted(os.environ)
        if key.startswith("COWRIE_") and key != "COWRIE_DEVICE_DIR"
    ]
    problems += tree_problems(folder)
    for place in (honeyfs, tree):
        if os.path.isdir(place) and os.listdir(place):
            problems.append(f"{place} is not empty: another machine is built anew at every start")
    marker = os.path.join(state, ".machine")
    if os.path.exists(marker):
        with open(marker, encoding="utf-8") as file:
            kept = file.read().strip()
        if kept != name:
            problems.append(f"{state} belongs to {kept or 'nobody'}, not to {name}")
    elif os.path.exists(os.path.join(state, ".honeyfs-dist-id")):
        problems.append(f"{state} belongs to the server of this image")
    return name, problems


if __name__ == "__main__":
    machine, reasons = problems_of(*sys.argv[1:5])
    if reasons:
        print("\n".join(f"device-check: {reason}" for reason in reasons), file=sys.stderr)
        sys.exit(78)
    print(machine)
