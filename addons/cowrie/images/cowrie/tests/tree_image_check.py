#!/usr/bin/env python3
"""Run inside the image build: visitors share the file tree and never see each other's changes."""

import copy
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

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
from cowrie.shell import fs  # noqa: E402
from cowrie.shell.protocol import HoneyPotInteractiveProtocol  # noqa: E402
from cowrie.test.fake_server import FakeAvatar, FakeServer  # noqa: E402
from cowrie.test.fake_transport import FakeTransport  # noqa: E402

# What a visitor can type that changes the tree, each as the first line of a session.
WRITING = (
    b"rmdir /srv",
    b"rmdir /opt/none /media",
    b"mkdir /tmp/b",
    b"mkdir -p /tmp/b/c",
    b"touch /tmp/d",
    b"rm /etc/hosts",
    b"rm -rf /home /var/log",
    b"mv /etc/issue /tmp/issue",
    b"mv /etc /tmp/etc",
    b"cp -r /etc /tmp/etc",
    b"chmod 777 /etc/shadow",
    b"chmod -R 700 /root",
    b"echo new > /tmp/a",
    b"echo more >> /etc/passwd",
    b"echo over > /etc/hostname",
    b"cat /etc/passwd | tee /opt/copy",
    b"echo aGk= | base64 -d > /usr/bin/ls",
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
        before = copy.deepcopy(honeyfs.get_tree())
        for line in WRITING:
            with self.subTest(line):
                shell, terminal = self.session()
                self.assertTrue(shell.fs.fs is honeyfs.get_tree())
                shell.lineReceived(line)
                self.assertTrue(honeyfs.get_tree() == before, "the shared tree changed")
                self.assertFalse(shell.fs.fs is honeyfs.get_tree(), terminal.value())

    def test_a_removed_directory_is_gone_for_this_visitor_only(self) -> None:
        one, terminal = self.session()
        two, _ = self.session()
        one.lineReceived(b"rmdir /srv; rmdir /srv /etc")
        self.assertFalse(one.fs.exists("/srv"))
        for told in (
            b"'/srv': No such file or directory",
            b"'/etc': Directory not empty",
        ):
            self.assertIn(b"rmdir: failed to remove " + told, terminal.value())
        self.assertTrue(two.fs.exists("/srv"))
        self.assertTrue(self.session()[0].fs.exists("/srv"))

    def test_a_shared_file_gets_no_stored_content(self) -> None:
        shell, _ = self.session()
        node = next(n for n in shell.fs.getfile("/usr/bin")[7] if n[1] == 2 and not n[9])
        shell.fs.update_realfile(node, __file__)
        self.assertFalse(node[9])

    def test_a_failed_start_is_tried_again(self) -> None:
        self.session()
        with (
            patch.object(fs, "_prepared", None),
            patch.object(fs.HoneyPotFilesystem, "init_honeyfs", side_effect=OSError) as walk,
        ):
            self.session()
            self.session()
            self.assertEqual(walk.call_count, 2)

    def test_changes_stay_in_the_session(self) -> None:
        one, _ = self.session()
        one.lineReceived(b"echo mine > /tmp/mine; rm /etc/hosts")
        two, _ = self.session()
        self.assertEqual(one.fs.file_contents("/tmp/mine"), b"mine\n")
        self.assertFalse(two.fs.exists("/tmp/mine"))
        self.assertTrue(two.fs.exists("/etc/hosts"))


if __name__ == "__main__":
    sys.exit(not unittest.main(exit=False).result.wasSuccessful())
