#!/usr/bin/env python3
"""Run inside the image build: a made-up small device, started as entrypoint.sh does."""

import os
import pickle
import sys
import tempfile
import time
import unittest

WORK = tempfile.mkdtemp()
TREE = os.path.join(WORK, "fs.pickle")
HONEYFS = os.path.join(WORK, "honeyfs")
WHEN = 1_700_000_000
BOOTED = int(time.time()) - (54 * 24 + 3) * 3600 - 7 * 60 - 20


def folder(name, *entries):
    return [name, 1, 0, 0, 4096, 0o40755, WHEN, list(entries), None, None]


def link(name):
    return [name, 0, 0, 0, 7, 0o120777, WHEN, None, "/bin/busybox", None]


def program(name):
    return [name, 2, 0, 0, 400_000, 0o100755, WHEN, None, None, None]


with open(TREE, "wb") as out:
    applets = [link(name) for name in ("ash", "cat", "chmod", "echo", "ls", "ps", "sh", "uptime")]
    tree = folder(
        "/",
        folder("bin", program("busybox"), *applets),
        folder("usr", folder("bin", link("wget"), link("id"), program("curl"))),
        folder("etc"),
        folder("tmp"),
        folder("root"),
        folder("proc", program("uptime")),
    )
    pickle.dump(tree, out)
os.makedirs(os.path.join(HONEYFS, "etc"))
for file, text in (
    ("passwd", "root:x:0:0:root:/root:/bin/ash\n"),
    ("group", "root:x:0:\n"),
    ("shadow", "root:!:1:0:99999:7:::\n"),
):
    with open(os.path.join(HONEYFS, "etc", file), "w") as out:
        out.write(text)

os.makedirs(os.path.join(WORK, "txtcmds/bin"))
os.makedirs(os.path.join(WORK, "txtcmds/usage"))
with open(os.path.join(WORK, "txtcmds/usage/curl"), "w") as out:
    out.write("Usage: curl\n")
with open(os.path.join(WORK, "txtcmds/bin/ps"), "w") as out:
    out.write("  PID USER       VSZ STAT COMMAND\n")

for option, value in {
    "HONEYPOT_DOWNLOAD_PATH": WORK,
    "HONEYPOT_CONTENTS_PATH": HONEYFS,
    "HONEYPOT_HOSTNAME": "gateway",
    "HONEYPOT_TXTCMDS_PATH": os.path.join(WORK, "txtcmds"),
    "SHELL_FILESYSTEM": TREE,
    "SHELL_SMALL_DEVICE": "true",
    "SHELL_LOGIN_SHELL": "/bin/ash",
    "SHELL_BUSYBOX_VERSION": "v9.9.9 (test)",
    "SHELL_ARCH": "linux-arm-lsb",
    "SHELL_BOOT_TIME": str(BOOTED),
}.items():
    os.environ[f"COWRIE_{option}"] = value
os.chdir("/cowrie/cowrie-git")

from cowrie.core import account_files  # noqa: E402
from cowrie.shell import device, fs  # noqa: E402
from cowrie.shell.protocol import HoneyPotInteractiveProtocol  # noqa: E402
from cowrie.telnet.userauth import HoneyPotTelnetAuthProtocol  # noqa: E402
from cowrie.test.fake_server import FakeAvatar, FakeServer  # noqa: E402
from cowrie.test.fake_transport import FakeTransport  # noqa: E402


class SmallDevice(unittest.TestCase):
    def setUp(self) -> None:
        server = FakeServer()
        server.arch = "linux-arm-lsb"
        server.fs = fs.HoneyPotFilesystem("linux-arm-lsb", "/root")
        self.shell = HoneyPotInteractiveProtocol(FakeAvatar(server))
        self.terminal = FakeTransport("", "31337")
        self.shell.makeConnection(self.terminal)
        self.addCleanup(self.shell.connectionLost)

    def says(self, line: str) -> bytes:
        self.terminal.clear()
        self.shell.lineReceived(f"{line}; echo =$?".encode())
        return self.terminal.value().rsplit(b"root@", 1)[0]

    def test_only_what_is_in_the_tree_exists(self) -> None:
        self.assertEqual(self.says("apt update"), b"-ash: apt: not found\n=127\n")
        for line in ("/usr/bin/apt", "python3", "apt", "sudo id", "system", "bash"):
            with self.subTest(line):
                self.assertIn(
                    b"not found\n=127",
                    self.says(line).replace(b"No such file or directory", b"not found"),
                )
        self.assertIn(b"uid=0", self.says("id"))
        self.assertEqual(self.says("cd /tmp && echo ok"), b"ok\n=0\n")

    def test_busybox(self) -> None:
        text = self.says("/bin/busybox")
        self.assertIn(b"BusyBox v9.9.9 (test) multi-call binary.", text)
        self.assertIn(b"ash, cat, chmod, echo, id, ls, ps, sh, uptime, wget", text)
        self.assertIn(b"NOPE: applet not found", self.says("/bin/busybox NOPE"))
        self.assertIn(b"apt: applet not found", self.says("busybox apt"))
        self.assertEqual(self.says("/bin/busybox echo hi"), b"hi\n=0\n")

    def test_a_file_of_the_visitor_is_no_command(self) -> None:
        for name in ("apt", "nvidia-smi", "yum"):
            with self.subTest(name):
                refused = f"-ash: /bin/{name}: Permission denied\n=126\n".encode()
                self.assertEqual(self.says(f"echo -n > /bin/{name}; {name}"), refused)
                self.assertEqual(self.says(f"chmod +x /bin/{name}; {name}"), b"=0\n")
        self.assertIn(b"Permission denied", self.says("echo > /tmp/ps; PATH=/tmp ps"))

    def test_help_is_the_shell_of_the_device(self) -> None:
        text = self.says("help")
        self.assertTrue(
            text.startswith(b"Built-in commands:\n------------------\n\t. : [ [[ alias")
        )
        self.assertNotIn(b"bash", text)

    def test_usage_never_names_a_server_program(self) -> None:
        head = b"BusyBox v9.9.9 (test) multi-call binary.\n\n"
        for name in ("cat", "chmod", "id", "ls", "wget"):
            for call in (name, f"busybox {name}"):
                with self.subTest(call):
                    self.assertEqual(self.says(f"{call} --help"), head + b"No help available\n=0\n")
        self.assertEqual(
            self.says("ls --version"),
            b"ls: unrecognized option '--version'\n" + head + b"No help available\n=1\n",
        )
        self.assertEqual(
            self.says("curl --version"), b"curl: unrecognized option: version\nUsage: curl\n=1\n"
        )

    def test_variables(self) -> None:
        environ = {"PATH": "/usr/local/bin:/usr/games", "TMOUT": "1800", "USER": "root"}
        device.environment(environ)
        self.assertEqual(environ, {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "USER": "root"})

    def test_a_stored_answer_comes_first(self) -> None:
        for line in ("ps", "/bin/ps", "busybox ps"):
            with self.subTest(line):
                self.assertEqual(self.says(line), b"  PID USER       VSZ STAT COMMAND\n=0\n")

    def test_uptime_counts_from_its_own_start(self) -> None:
        self.assertRegex(
            self.says("uptime"),
            rb"^ \d\d:\d\d:\d\d up 54 days,  3:07,  load average: 0\.\d\d, 0\.\d\d, 0\.\d\d\n=0\n$",
        )
        self.assertEqual(int(float(self.says("cat /proc/uptime").split()[0])) // 3600, 54 * 24 + 3)

    def test_uptime_texts(self) -> None:
        for seconds, text in ((59, "0 min"), (3600, " 1:00"), (90_000, "1 day,  1:00")):
            self.assertIn(f" up {text},  load average: ", device.uptime_line(seconds))

    def test_programs_are_for_its_processor(self) -> None:
        self.assertTrue(self.says("cat /bin/echo").startswith(b"\x7fELF\x01\x01\x01"))

    def test_sign_in(self) -> None:
        self.assertEqual(HoneyPotTelnetAuthProtocol.loginPrompt, b"gateway login: ")

    def test_new_account_gets_its_shell(self) -> None:
        account_files.settle({"guest": "x"}, account_files.Path(HONEYFS))
        self.assertIn(
            "guest:x:1000:1000::/home/guest:/bin/ash",
            account_files.read(account_files.Path(HONEYFS, "etc/passwd")),
        )
        self.assertEqual(os.listdir(os.path.join(HONEYFS, "home/guest")), [])


if __name__ == "__main__":
    sys.exit(not unittest.main(exit=False).result.wasSuccessful())
