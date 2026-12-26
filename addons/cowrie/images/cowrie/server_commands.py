"""Commands of a Linux server that cowrie does not have.

Installed as cowrie.commands.server by server_commands_patch.py. What they say
comes from the decoy's other answers, so that two commands never disagree: the
address and card from ifconfig, the processes from ps, the release from
/etc/os-release. Nothing is run and nothing is asked over the network.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import time
from collections.abc import Iterator

from cowrie.commands import ifconfig
from cowrie.commands.command import Command_command
from cowrie.core.config import CowrieConfig
from cowrie.core.uuid import get_uuid
from cowrie.shell.command import HoneyPotCommand

commands = {}


def everywhere(command: type[HoneyPotCommand], *paths: str) -> None:
    """Register a program under its name and its path."""
    for path in paths:
        commands[path] = commands[path.rsplit("/", 1)[-1]] = command


class ServerCommand(HoneyPotCommand):
    def fail(self, text: str, code: int) -> None:
        self.errorWrite(text)
        self.exit_code = code

    def canned(self, path: str) -> str:
        """What the decoy answers with a stored text, "" if it has none."""
        return (self.protocol._text_command_output(path) or b"").decode("utf-8", "replace")

    def processes(self) -> Iterator[tuple[str, int, str]]:
        """(user, number, command line) of every line of ps."""
        for line in self.canned("/bin/ps").splitlines()[1:]:
            row = line.split(None, 10)
            if len(row) == 11 and row[1].isdigit():
                yield row[0], int(row[1]), re.sub(r"^\\_ ", "", row[10].strip())


# --- words of the shell itself ---------------------------------------------


class Command_silent(HoneyPotCommand):
    """enable, hash, trap, wait: they say nothing when all is well."""

    def call(self) -> None:
        return


for word in ("enable", "hash", "trap", "wait"):
    commands[word] = Command_silent


class Command_type(Command_command):
    def start(self) -> None:
        names = list(self.args)
        short = bool(names) and names[0] == "-t"
        if names and re.fullmatch(r"-[afptP]+", names[0]):
            names.pop(0)
        self.exit_code = 0
        for name in names:
            found = self.lookup(name)
            if found is None:
                self.exit_code = 1
                if not short:
                    self.errorWrite(f"{self.shell.error_prefix()}type: {name}: not found\n")
                continue
            kind, path = found
            if short:
                self.write(f"{kind}\n")
            else:
                self.write(
                    f"{name} is "
                    + {"file": path, "keyword": "a shell keyword"}.get(
                        kind, f"a {'shell ' if kind == 'builtin' else ''}{kind}"
                    )
                    + "\n"
                )
        self.exit(self.exit_code)


commands["type"] = Command_type


# --- network ----------------------------------------------------------------


def card(maker: str, whose: str) -> str:
    """A hardware address of this maker, always the same on one installation."""
    own = hashlib.sha256(f"{get_uuid()}:{whose}".encode()).hexdigest()
    return f"{maker}:{own[:2]}:{own[2:4]}:{own[4:6]}"


def link_local(hardware: str) -> str:
    """The IPv6 address a card gives itself."""
    a, b, c, d, e, f = (int(part, 16) for part in hardware.split(":"))
    packed = bytes((0xFE, 0x80, 0, 0, 0, 0, 0, 0, a ^ 2, b, c, 0xFF, 0xFE, d, e, f))
    return f"{ipaddress.IPv6Address(packed)}/64"


# cowrie draws both at random at every start, also ones no card can have
ifconfig.HWaddr = card("b0:7b:25", "eth0")
ifconfig.inet6 = link_local(ifconfig.HWaddr)
GATEWAY = card("00:1c:73", "gateway")


class Command_ip(ServerCommand):
    def call(self) -> None:
        words = [word for word in self.args if not word.startswith("-")]
        what = words[0] if words else ""
        if what and "address".startswith(what):
            self.links(addresses=True)
        elif what and "link".startswith(what):
            self.links(addresses=False)
        elif what and "route".startswith(what):
            net = self.network()
            self.write(
                f"default via {net[1]} dev eth0 proto static \n"
                f"{net} dev eth0 proto kernel scope link src {self.protocol.kippoIP} \n"
            )
        elif what and "neighbour".startswith(what):
            self.write(f"{self.network()[1]} dev eth0 lladdr {GATEWAY} REACHABLE\n")
        elif what:
            self.fail(f'Object "{what}" is unknown, try "ip help".\n', 1)
        else:
            self.fail(
                "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n"
                "       ip [ -force ] -batch filename\n",
                255,
            )

    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(f"{self.protocol.kippoIP}/24", strict=False)

    def links(self, *, addresses: bool) -> None:
        always = "       valid_lft forever preferred_lft forever\n"
        out = (
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN"
            f"{' ' if addresses else ' mode DEFAULT '}group default qlen 1000\n"
            "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
        )
        if addresses:
            out += f"    inet 127.0.0.1/8 scope host lo\n{always}    inet6 ::1/128 scope host \n{always}"
        out += (
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP"
            f"{' ' if addresses else ' mode DEFAULT '}group default qlen 1000\n"
            f"    link/ether {ifconfig.HWaddr} brd ff:ff:ff:ff:ff:ff\n"
        )
        if addresses:
            out += (
                f"    inet {self.protocol.kippoIP}/24 brd {self.network()[255]} scope global eth0\n{always}"
                f"    inet6 {ifconfig.inet6} scope link \n{always}"
            )
        self.write(out)


everywhere(Command_ip, "/usr/sbin/ip")


# --- services ---------------------------------------------------------------

# unit -> (what it is, how its process begins in ps; "" for one that failed)
UNITS = {
    "apache2": ("The Apache HTTP Server", "/usr/sbin/apache2"),
    "cron": ("Regular background program processing daemon", "/usr/sbin/cron"),
    "dbus": ("D-Bus System Message Bus", "/usr/bin/dbus-daemon"),
    "docker": ("Docker Application Container Engine", ""),
    "multipathd": ("Device-Mapper Multipath Device Controller", "/sbin/multipathd"),
    "nmbd": ("Samba NMB Daemon", "/usr/sbin/nmbd"),
    "smbd": ("Samba SMB Daemon", "/usr/sbin/smbd"),
    "ssh": ("OpenBSD Secure Shell server", "sshd:"),
    "sssd": ("System Security Services Daemon", "/usr/sbin/sssd"),
    "systemd-timesyncd": ("Network Time Synchronization", "/lib/systemd/systemd-timesyncd"),
    "systemd-udevd": (
        "Rule-based Manager for Device Events and Files",
        "/lib/systemd/systemd-udevd",
    ),
    "winbind": ("Samba Winbind Daemon", "/usr/sbin/winbindd"),
}
CHANGES = ("start", "stop", "restart", "reload", "enable", "disable", "mask", "unmask", "kill")


class Command_systemctl(ServerCommand):
    def call(self) -> None:
        words = [word for word in self.args if not word.startswith("-")]
        action, names = (words[0], words[1:]) if words else ("list-units", [])
        if action in ("list-units", "list-unit-files"):
            self.listing(files=action == "list-unit-files")
        elif action in ("daemon-reload", "daemon-reexec", "reset-failed"):
            self.allowed()
        elif action in (*CHANGES, "status", "is-active", "is-enabled", "is-failed", "cat", "show"):
            if not names and action != "status":
                self.fail("Too few arguments.\n", 1)
            for name in names:
                self.one(action, name)
        else:
            self.fail(f"Unknown command verb {action}.\n", 1)

    def allowed(self) -> bool:
        if self.user["uid"] == 0:
            return True
        self.fail("Failed to reload daemon: Interactive authentication required.\n", 1)
        return False

    def number(self, unit: str) -> int | None:
        begins = UNITS[unit][1]
        if not begins:
            return None
        return next((n for _, n, line in self.processes() if line.startswith(begins)), None)

    def one(self, action: str, name: str) -> None:
        unit = name.removesuffix(".service")
        unit = {"sshd": "ssh"}.get(unit, unit)
        full = f"{unit}.service"
        if action in ("is-active", "is-enabled", "is-failed"):
            number = self.number(unit) if unit in UNITS else None
            state = "active" if number else "failed" if unit in UNITS else "inactive"
            if action == "is-enabled":
                if unit not in UNITS:
                    self.fail(
                        f"Failed to get unit file state for {full}: No such file or directory\n", 1
                    )
                    return
                state = "enabled"
            self.write(f"{state}\n")
            good = {"is-active": state == "active", "is-failed": state == "failed"}
            self.exit_code = 0 if good.get(action, True) else 3 if action == "is-active" else 1
        elif unit not in UNITS:
            text = {
                "status": f"Unit {full} could not be found.\n",
                "cat": f"No files found for {full}.\n",
            }.get(action, f"Failed to {action} {full}: Unit {full} not found.\n")
            if action in ("enable", "disable", "mask", "unmask"):
                text = f"Failed to {action} unit: Unit file {full} does not exist.\n"
            self.fail(text, {"status": 4, "cat": 1, "enable": 1, "disable": 1}.get(action, 5))
        elif action == "status":
            self.status(unit)
        elif action in CHANGES:
            if self.user["uid"] != 0:
                self.fail(f"Failed to {action} {full}: Interactive authentication required.\n", 1)
            elif not UNITS[unit][1] and action in ("start", "restart"):
                self.fail(
                    f"Job for {full} failed because the control process exited with error code.\n"
                    f'See "systemctl status {full}" and "journalctl -xeu {full}" for details.\n',
                    1,
                )

    def status(self, unit: str) -> None:
        about, _ = UNITS[unit]
        number = self.number(unit)
        mark, state = ("●", "active (running)") if number else ("×", "failed (Result: exit-code)")
        out = (
            f"{mark} {unit}.service - {about}\n"
            f"     Loaded: loaded (/lib/systemd/system/{unit}.service; enabled; vendor preset: enabled)\n"
            f"     Active: {state}\n"
        )
        if number:
            line = next(line for _, n, line in self.processes() if n == number)
            out += f"   Main PID: {number} ({line.split()[0].rsplit('/', 1)[-1].rstrip(':')})\n     CGroup: /system.slice/{unit}.service\n             └─{number} {line}\n"
        else:
            self.exit_code = 3
        self.write(out)

    def listing(self, *, files: bool) -> None:
        if files:
            rows = [f"{unit + '.service':<28}enabled enabled" for unit in UNITS]
            head, tail = (
                f"{'UNIT FILE':<28}STATE   VENDOR PRESET",
                f"\n{len(rows)} unit files listed.\n",
            )
        else:
            rows = [
                f"{' ' if self.number(unit) else '●'} {unit + '.service':<28}loaded "
                f"{'active running' if self.number(unit) else 'failed failed '} {about}"
                for unit, (about, _) in UNITS.items()
            ]
            head, tail = (
                f"  {'UNIT':<28}LOAD   ACTIVE SUB     DESCRIPTION",
                f"\n{len(rows)} loaded units listed.\n",
            )
        self.write("\n".join([head, *rows]) + "\n" + tail)


everywhere(Command_systemctl, "/usr/bin/systemctl")


class Command_docker(ServerCommand):
    """The client is there, its service failed: the same as systemctl says."""

    def call(self) -> None:
        words = [word for word in self.args if not word.startswith("-")]
        if "--version" in self.args or "-v" in self.args:
            self.write("Docker version 24.0.7, build afdd53b\n")
        elif not words:
            self.write(
                "\nUsage:  docker [OPTIONS] COMMAND\n\nA self-sufficient runtime for containers\n"
            )
        else:
            tail = "\nSee 'docker run --help'.\n" if words[0] in ("run", "create") else "\n"
            start = "docker: " if words[0] in ("run", "create") else ""
            self.fail(
                f"{start}Cannot connect to the Docker daemon at unix:///var/run/docker.sock. "
                f"Is the docker daemon running?{'.' if start else ''}{tail}",
                125 if start else 1,
            )


everywhere(Command_docker, "/usr/bin/docker")


# --- machine and processes --------------------------------------------------


class Command_nvidia_smi(ServerCommand):
    """The stored picture with the time of asking, and the two short questions."""

    def call(self) -> None:
        text = self.canned("/usr/bin/nvidia-smi")
        cards = re.findall(
            r"^\|\s+(\d+)\s+(NVIDIA \S+)\s+On.*?\n\|.*?(\d+)MiB / (\d+)MiB \|\s+(\d+)%", text, re.M
        )
        driver = re.search(r"Driver Version: (\S+)", text)
        query = next((a for a in self.args if a.startswith("--query-gpu=")), "")
        if "-L" in self.args:
            for number, name, *_ in cards:
                self.write(f"GPU {number}: {name}\n")
        elif query:
            self.query(query.split("=", 1)[1].split(","), cards, driver[1] if driver else "")
        else:
            now = time.strftime("%a %b %e %H:%M:%S %Y       ", time.gmtime())
            self.write("\n".join([now, *text.splitlines()[1:]]) + "\n")

    def query(self, fields: list[str], cards: list[tuple[str, ...]], driver: str) -> None:
        plain = "nounits" in " ".join(self.args)
        unit = "" if plain else " MiB"
        rows = []
        for number, name, used, total, load in cards:
            known = {
                "index": number,
                "name": name,
                "gpu_name": name,
                "count": str(len(cards)),
                "driver_version": driver,
                "memory.used": used + unit,
                "memory.total": total + unit,
                "memory.free": str(int(total) - int(used)) + unit,
                "utilization.gpu": load + ("" if plain else " %"),
            }
            wrong = next((field for field in fields if field.strip() not in known), None)
            if wrong is not None:
                self.fail(f'Field "{wrong}" is not a valid field to query.\n\n', 2)
                return
            rows.append(", ".join(known[field.strip()] for field in fields))
        if "noheader" not in " ".join(self.args):
            rows.insert(0, ", ".join(field.strip() for field in fields))
        self.write("\n".join(rows) + "\n")


everywhere(Command_nvidia_smi, "/usr/bin/nvidia-smi")


class Command_hostnamectl(ServerCommand):
    def call(self) -> None:
        path = "/etc/os-release"  # a visitor may have removed it
        text = self.fs.file_contents(path) if self.fs.isfile(path) else b""
        release = text.decode("utf-8", "replace")
        name = re.search(r'^PRETTY_NAME="?([^"\n]*)', release, re.M)
        kernel = CowrieConfig.get("shell", "kernel_version", fallback="")
        self.write(
            f" Static hostname: {self.protocol.hostname}\n"
            "       Icon name: computer-server\n"
            "         Chassis: server\n"
            f"Operating System: {name[1] if name else 'Linux'}\n"
            f"          Kernel: Linux {kernel}\n"
            "    Architecture: x86-64\n"
        )


everywhere(Command_hostnamectl, "/usr/bin/hostnamectl")


class Command_pgrep(ServerCommand):
    """pgrep, pkill and killall look at the processes ps shows."""

    def call(self) -> None:
        name = getattr(self.pp, "argv0", "pgrep").rsplit("/", 1)[-1]
        words = [word for word in self.args if not word.startswith("-")]
        if not words:
            text = (
                "Usage: killall [OPTION]... [--] NAME...\n"
                if name == "killall"
                else (
                    f"{name}: no matching criteria specified\nTry `{name} --help' for more information.\n"
                )
            )
            self.fail(text, 1 if name == "killall" else 2)
            return
        for word in words if name == "killall" else words[-1:]:
            self.one(name, word)

    def one(self, name: str, word: str) -> None:
        whole = any(re.fullmatch(r"-\w*f\w*", option) for option in self.args)
        hits = []
        for user, number, line in self.processes():
            short = line.split()[0].rsplit("/", 1)[-1].rstrip(":")
            if name == "killall":
                found = short == word
            else:
                found = word in (line if whole else short)
            if found:
                hits.append((user, number, short))
        if not hits:
            self.exit_code = 1
            if name == "killall":
                self.errorWrite(f"{word}: no process found\n")
        elif name == "pgrep":
            names = "-l" in self.args
            self.write("".join(f"{n}{' ' + short if names else ''}\n" for _, n, short in hits))
        elif self.user["uid"] != 0:
            for _, number, short in hits:
                what = f"{short}({number})" if name == "killall" else f"killing pid {number} failed"
                self.errorWrite(f"{what}: Operation not permitted\n")
            self.exit_code = 1


everywhere(Command_pgrep, "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall")
