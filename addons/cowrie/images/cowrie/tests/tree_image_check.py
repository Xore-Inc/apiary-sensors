#!/usr/bin/env python3
"""Run inside the image build: visitors share the file tree and never see each other's changes."""

import copy
import os
import sys
import tempfile
import unittest

WORK = tempfile.mkdtemp()
for option, value in {
    "HONEYPOT_CONTENTS_PATH": "honeyfs.dist",
    "HONEYPOT_TXTCMDS_PATH": "txtcmds.dist",
    "HONEYPOT_DOWNLOAD_PATH": WORK,
    "HONEYPOT_STATE_PATH": WORK,
    "HONEYPOT_TTYLOG": "false",
    "SHELL_FILESYSTEM": "/cowrie/cowrie-git/fs.pickle.dist",
}.items():
    os.environ[f"COWRIE_{option}"] = value
os.chdir("/cowrie/cowrie-git")

from cowrie.core import honeyfs  # noqa: E402
from cowrie.shell.protocol import HoneyPotInteractiveProtocol  # noqa: E402
from cowrie.test.fake_server import FakeAvatar, FakeServer  # noqa: E402
from cowrie.test.fake_transport import FakeTransport  # noqa: E402

# Everything a visitor can type that changes the tree.
WRITING = (
    b"echo new > /tmp/a",
    b"echo more >> /etc/passwd",
    b"echo over > /etc/hostname",
    b"mkdir -p /tmp/b/c; touch /tmp/b/d; rmdir /tmp/b/c",
    b"rm -rf /etc/hosts /home /var/log",
    b"mv /etc/issue /tmp/issue; cp -r /etc /tmp/etc",
    b"chmod 777 /etc/shadow; chmod -R 700 /root",
    b"chown 1000:1000 /etc/group",
    b"touch /etc/os-release",
    b"cat /etc/passwd | tee /opt/copy",
    b"echo aGk= | base64 -d > /usr/bin/ls",
    b"dd if=/etc/passwd of=/etc/fstab",
)


class SharedTree(unittest.TestCase):
    def session(self) -> tuple[HoneyPotInteractiveProtocol, FakeTransport]:
        shell = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        terminal = FakeTransport("", "31337")
        shell.makeConnection(terminal)
        self.addCleanup(shell.connectionLost)
        terminal.clear()
        return shell, terminal

    def test_reading_shares_and_writing_copies(self) -> None:
        shell, terminal = self.session()
        shell.lineReceived(b"cat /etc/hostname; ls -la /etc; id")
        self.assertIn(b"gpu01", terminal.value())
        self.assertTrue(shell.fs.fs is honeyfs.get_tree())
        shell.lineReceived(b"echo x > /tmp/x")
        self.assertFalse(shell.fs.fs is honeyfs.get_tree())

    def test_nothing_a_visitor_types_changes_the_shared_tree(self) -> None:
        self.session()
        before, copied = copy.deepcopy(honeyfs.get_tree()), 0
        for line in WRITING:
            with self.subTest(line):
                shell, _ = self.session()
                self.assertTrue(shell.fs.fs is honeyfs.get_tree())
                shell.lineReceived(line)
                self.assertTrue(honeyfs.get_tree() == before, "the shared tree changed")
                copied += shell.fs.fs is not honeyfs.get_tree()
        self.assertGreaterEqual(copied, 9)  # cowrie plays some of them without writing

    def test_changes_stay_in_the_session(self) -> None:
        one, _ = self.session()
        one.lineReceived(b"echo mine > /tmp/mine; rm /etc/hosts")
        two, _ = self.session()
        self.assertEqual(one.fs.file_contents("/tmp/mine"), b"mine\n")
        self.assertFalse(two.fs.exists("/tmp/mine"))
        self.assertTrue(two.fs.exists("/etc/hosts"))


if __name__ == "__main__":
    sys.exit(not unittest.main(exit=False).result.wasSuccessful())
