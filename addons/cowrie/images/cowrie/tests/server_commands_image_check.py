#!/usr/bin/env python3
"""Run inside the image build: the added commands answer and agree with the others."""

import os
import re
import subprocess
import sys
import tempfile
import unittest

WORK = tempfile.mkdtemp()
TREE = os.path.join(WORK, "fs.pickle")
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = WORK
os.environ["COWRIE_HONEYPOT_STATE_PATH"] = WORK
os.environ["COWRIE_HONEYPOT_CONTENTS_PATH"] = "honeyfs.dist"
os.environ["COWRIE_HONEYPOT_TXTCMDS_PATH"] = "txtcmds.dist"
os.environ["COWRIE_HONEYPOT_INTERNET_FACING_IP"] = "192.0.2.42"
os.environ["COWRIE_HONEYPOT_INTERNET_FACING_IPV6"] = ""
os.environ["COWRIE_SHELL_FILESYSTEM"] = TREE
os.chdir("/cowrie/cowrie-git")
with open("fs.pickle.dist", "rb") as source, open(TREE, "wb") as target:
    target.write(source.read())
subprocess.run(  # noqa: S603 - the image's own script
    [sys.executable, "bin/sync-fs.py", TREE, "honeyfs.dist", "honeyfs.dist", "txtcmds.dist"],
    check=True,
)

from cowrie.commands import server  # noqa: E402
from cowrie.shell import fs  # noqa: E402
from cowrie.shell.protocol import HoneyPotInteractiveProtocol  # noqa: E402
from cowrie.test.fake_server import FakeAvatar, FakeServer  # noqa: E402
from cowrie.test.fake_transport import FakeTransport  # noqa: E402

UNITS = "apache2 cron dbus multipathd nmbd smbd ssh sssd systemd-timesyncd systemd-udevd winbind"


class ServerCommands(unittest.TestCase):
    def setUp(self) -> None:
        server = FakeServer()
        server.fs = fs.HoneyPotFilesystem("linux-x64-lsb", "/root")
        self.shell = HoneyPotInteractiveProtocol(FakeAvatar(server))
        self.terminal = FakeTransport("", "31337")
        self.shell.makeConnection(self.terminal)
        self.addCleanup(self.shell.connectionLost)

    def says(self, line: str) -> str:
        self.terminal.clear()
        self.shell.lineReceived(f"{line}; echo =$?".encode())
        return self.terminal.value().decode().rsplit("root@", 1)[0]

    def test_every_command_is_found_by_name_path_and_which(self) -> None:
        for name in (
            "ip a",
            "systemctl",
            "docker ps",
            "nvidia-smi",
            "hostnamectl",
            "top",
            "lastlog",
        ):
            with self.subTest(name):
                program = name.split()[0]
                path = self.says(f"which {program}").split("\n")[0]
                self.assertTrue(path.startswith("/usr/"), path)
                self.assertEqual(self.says(f"which {program}"), f"{path}\n=0\n")
                for line in (name, name.replace(program, path, 1)):
                    self.assertNotIn("not found", self.says(line))
                self.assertIn("-rwxr-xr-x", self.says(f"ls -l {path}"))

    def test_shell_words(self) -> None:
        self.assertEqual(self.says("enable"), "=0\n")
        self.assertEqual(self.says("type cd"), "cd is a shell builtin\n=0\n")
        self.assertEqual(self.says("type docker"), "docker is /usr/bin/docker\n=0\n")
        self.assertEqual(self.says("type -t docker cd if"), "file\nbuiltin\nkeyword\n=0\n")
        self.assertIn("type: nothing: not found\n=1", self.says("type nothing"))

    def test_ip_and_ifconfig_show_the_same_address_and_card(self) -> None:
        old, new = self.says("ifconfig"), self.says("ip addr show")
        card = re.search(r"HWaddr (\S+)", old)[1]
        self.assertIn(f"link/ether {card} ", new)
        self.assertEqual(server.card("b0:7b:25", "eth0"), card)
        self.assertNotIn(card[9:], self.says("ip neigh"))
        self.assertEqual(server.link_local("02:00:5e:10:20:30"), "fe80::5eff:fe10:2030/64")
        self.assertIn(server.link_local(card), new)
        for text in (old, new):
            self.assertIn("192.0.2.42", text)
        self.assertNotIn("inet", self.says("ip link").replace("link/", ""))
        self.assertIn("default via 192.0.2.1 dev eth0", self.says("ip r"))
        self.assertIn("=1", self.says("ip nonsense"))

    def test_services_are_the_processes_of_ps(self) -> None:
        listing, processes = self.says("systemctl list-units"), self.says("ps aux")
        for unit in UNITS.split():
            with self.subTest(unit):
                self.assertRegex(listing, rf" {unit}\.service +loaded active running")
                number = re.search(r"Main PID: (\d+)", self.says(f"systemctl status {unit}"))[1]
                self.assertRegex(processes, rf"(?m)^\S+ +{number} ")
        self.assertEqual(self.says("systemctl is-active ssh"), "active\n=0\n")
        self.assertEqual(self.says("systemctl stop cron"), "=0\n")
        self.assertIn("could not be found.\n=4", self.says("systemctl status nothing"))
        self.assertIn("nothing.service not found.\n=5", self.says("systemctl restart nothing"))

    def test_docker_says_the_same_as_its_service(self) -> None:
        self.assertIn("Is the docker daemon running?\n=1", self.says("docker ps"))
        self.assertIn("=125", self.says("docker run -it alpine sh"))
        self.assertEqual(self.says("systemctl is-active docker"), "failed\n=3\n")
        self.assertIn("control process exited", self.says("systemctl start docker"))

    def test_graphics_cards(self) -> None:
        self.assertEqual(self.says("nvidia-smi -L").count("GPU "), 2)
        rows = self.says("nvidia-smi --query-gpu=name,memory.total --format=csv,noheader")
        self.assertEqual(rows.count("NVIDIA A100-SXM4-80GB, 81920 MiB\n"), 2)
        self.assertIn("NVIDIA-SMI", self.says("nvidia-smi"))
        self.assertIn("=2", self.says("nvidia-smi --query-gpu=nonsense"))

    def test_processes_by_name(self) -> None:
        self.assertRegex(self.says("pgrep cron"), r"^\d+\n=0")
        self.assertEqual(self.says("pkill -9 nothing"), "=1\n")
        self.assertEqual(self.says("killall nothing"), "nothing: no process found\n=1\n")

    def test_release(self) -> None:
        self.assertIn("Operating System: Ubuntu 22.04", self.says("hostnamectl"))
        self.says("rm /etc/os-release")
        self.assertIn("Operating System: Linux\n", self.says("hostnamectl"))


if __name__ == "__main__":
    sys.exit(not unittest.main(exit=False).result.wasSuccessful())
