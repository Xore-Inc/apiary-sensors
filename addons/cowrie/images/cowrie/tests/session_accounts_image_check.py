#!/usr/bin/env python3
"""Run inside the image build: accounts that exist in one session only, with made-up rules."""

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

WORK = tempfile.mkdtemp()
for option, value in {
    "HONEYPOT_CONTENTS_PATH": "honeyfs.dist",
    "HONEYPOT_TXTCMDS_PATH": "txtcmds.dist",
    "HONEYPOT_DOWNLOAD_PATH": WORK,
    "HONEYPOT_STATE_PATH": WORK,
    "HONEYPOT_TTYLOG": "false",
    "HONEYPOT_AUTH_CLASS": "AccountList",
    "SHELL_FILESYSTEM": "/cowrie/cowrie-git/fs.pickle.dist",
}.items():
    os.environ[f"COWRIE_{option}"] = value
os.chdir("/cowrie/cowrie-git")

from cowrie.core import account_files, honeyfs  # noqa: E402
from cowrie.core.checkers import HoneypotPasswordChecker  # noqa: E402
from cowrie.shell import fs, pwd  # noqa: E402
from cowrie.shell.avatar import CowrieUser  # noqa: E402
from cowrie.shell.filetransfer import SFTPServerForCowrieUser  # noqa: E402
from cowrie.shell.protocol import HoneyPotInteractiveProtocol  # noqa: E402
from cowrie.shell.server import CowrieServer  # noqa: E402
from cowrie.shell.telnet import HoneyPotTelnetSession  # noqa: E402
from cowrie.test.fake_transport import FakeTransport  # noqa: E402

# Lets everybody in whose password begins with "yes"; the accounts are the name and one more.
(Path(WORK) / "accounts.txt").write_text("listed:always\n")
(Path(WORK) / "login_policy.py").write_text("""
from cowrie.core.account_files import new_salt, sha512_crypt
def decide(user, password, src_ip, accounts):
    if password == "fault":
        raise ValueError
    return {
        "accept": password.startswith("yes"),
        "names": [(n, sha512_crypt(password, new_salt())) for n in ("first", user)],
        "record": {"signin_how": "rule", "signin_attempt": 4, "username": "other", "signin_x": []},
    }
""")


class Events:
    def __init__(self) -> None:
        self.seen: list[tuple[str, dict]] = []

    def dispatch(self, eventid: str, _text: str = "", **fields: object) -> None:
        self.seen.append((eventid, fields))


class Session(unittest.TestCase):
    def sign_in(self, user: bytes, password: bytes) -> tuple[bytes | None, dict]:
        events = Events()
        name = HoneypotPasswordChecker().checkUserPass(user, password, "192.0.2.1", events)
        self.assertEqual(len(events.seen), 1)
        self.assertEqual(
            events.seen[0][0], f"cowrie.login.{'success' if name is not None else 'failed'}"
        )
        return name, events.seen[0][1]

    def shell(self, user: bytes, telnet: bool = False) -> tuple:
        name, _ = self.sign_in(user, b"yes")
        server = CowrieServer(None)
        avatar = (HoneyPotTelnetSession if telnet else CowrieUser)(name, server)
        if not telnet:
            server.initFileSystem(avatar.home)
            avatar.environ = {"HOME": avatar.home, "PATH": "/usr/bin:/bin", "TMOUT": "1800"}
            avatar.avatar, avatar.windowSize = avatar, [25, 80]
        shell = HoneyPotInteractiveProtocol(avatar)
        terminal = FakeTransport("", "31337")
        shell.makeConnection(terminal)
        self.addCleanup(shell.connectionLost)

        def run(line: bytes) -> str:
            terminal.clear()
            shell.lineReceived(line)
            return terminal.value().decode()

        return avatar, run

    def test_the_event(self) -> None:
        name, event = self.sign_in(b"visitor", b"yes1")
        self.assertEqual(name, b"visitor")
        self.assertEqual((event["signin_how"], event["signin_attempt"]), ("rule", 4))
        self.assertEqual(event["username"], "visitor")
        self.assertNotIn("signin_x", event)
        name, event = self.sign_in(b"visitor", b"no")
        self.assertIsNone(name)
        self.assertEqual(event["signin_attempt"], 4)
        self.assertIsNone(self.sign_in(b"visitor", b"fault")[0])
        self.assertIsNone(self.sign_in(b"../up", b"yes")[0])
        name, event = self.sign_in(b"listed", b"always")
        self.assertEqual((name, getattr(name, "names", None)), (b"listed", ()))
        self.assertNotIn("signin_how", event)
        self.assertEqual((Path(WORK) / "accounts.txt").read_text(), "listed:always\n")

    def test_one_user_everywhere(self) -> None:
        for telnet in (False, True):
            with self.subTest(telnet=telnet):
                avatar, run = self.shell(b"visitor", telnet)
                uid = avatar.uid
                self.assertGreaterEqual(uid, account_files.FIRST_UID)
                self.assertEqual(avatar.home, "/home/visitor")
                self.assertIn(f"uid={uid}(visitor)", run(b"id"))
                passwd = run(b"cat /etc/passwd")
                self.assertRegex(passwd, rf"\nvisitor:x:{uid}:{uid}::/home/visitor:/bin/bash\r?\n")
                self.assertRegex(passwd, r"\nfirst:x:\d+:")
                self.assertIn(f"visitor:x:{uid}:", run(b"cat /etc/group"))
                self.assertRegex(run(b"ls -la /home/visitor"), r"visitor +visitor .*\.bashrc")
                self.assertRegex(run(b"ls -l /home"), r"visitor +visitor .* visitor")
                self.assertIn("fi", run(b"cat ~/.bashrc"))
                self.assertIn("/home/visitor", run(b"pwd"))
                self.assertIn(".bashrc", run(b"ls -a ~"))
                size = run(b"ls -l /etc/passwd").split()[4]
                self.assertEqual(run(b"wc -c < /etc/passwd").split()[0], size)

    def test_the_shadow_line_holds_the_password(self) -> None:
        for user in (b"visitor", b"root"):
            _, run = self.shell(user)
            line = next(
                x for x in run(b"cat /etc/shadow").split("\n") if x.startswith(user.decode() + ":")
            )
            self.assertTrue(account_files.matches(line, "yes"), line)

    def test_root_is_root(self) -> None:
        avatar, run = self.shell(b"root")
        self.assertEqual((avatar.uid, avatar.home), (0, "/root"))
        self.assertEqual(run(b"cat /etc/passwd").count("root:x:0:"), 1)

    def test_nobody_else_sees_it(self) -> None:
        before = repr(honeyfs.get_tree())
        _, run = self.shell(b"visitor")
        run(b"echo mine > /home/visitor/x; rm /etc/issue; mkdir /tmp/y")
        self.assertIn("mine", run(b"cat /home/visitor/x"))
        _, other = self.shell(b"somebody")
        self.assertNotIn("visitor", other(b"cat /etc/passwd; ls /home"))
        self.assertIn("issue", other(b"ls /etc"))
        self.assertEqual(repr(honeyfs.get_tree()), before)
        self.assertNotIn("visitor", (Path("honeyfs.dist") / "etc/passwd").read_text())

    def test_su_and_sftp_know_the_accounts(self) -> None:
        avatar, run = self.shell(b"visitor")
        self.assertNotIn("does not exist", run(b"su first"))
        self.assertIn("does not exist", self.shell(b"visitor")[1](b"su nobodyhere"))
        avatar.conn = type("C", (), {"transport": type("T", (), {"events": Events()})()})()
        listing = [x[1] for x in SFTPServerForCowrieUser(avatar).openDirectory("/home/visitor")]
        self.assertTrue(any("visitor" in x and ".bashrc" in x for x in listing), listing)

    def test_arriving_stays_cheap(self) -> None:
        name, _ = self.sign_in(b"visitor", b"yes")
        start = time.perf_counter()
        for _ in range(20):
            server = CowrieServer(None)
            server.initFileSystem(CowrieUser(name, server).home)
        self.assertLess((time.perf_counter() - start) / 20, 0.02)

    def test_without_such_accounts_nothing_changes(self) -> None:
        server = CowrieServer(None)
        user = CowrieUser(b"unknownname", server)
        self.assertTrue(user.temporary)
        server.initFileSystem(user.home)
        self.assertIsNone(server.fs.accounts)
        self.assertIs(server.fs.fs, honeyfs.get_tree())
        self.assertEqual(pwd.Passwd().getpwnam("root")["pw_uid"], 0)


if __name__ == "__main__":
    fs.HoneyPotFilesystem("linux-x64-lsb", "/root")
    sys.exit(not unittest.main(exit=False).result.wasSuccessful())
