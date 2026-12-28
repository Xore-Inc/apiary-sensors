#!/usr/bin/env python3
"""Test cowrie/account_auth.py and its patch: one password per account, the same
answer for everybody, generated once and kept private.

Usage: python arcane/home/honeypot-cowrie/cowrie/tests/test_account_auth.py
"""

import importlib.util
import stat
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

COWRIE = Path(__file__).resolve().parents[1]


class FakeLogger:
    def error(self, *_args, **_kwargs):
        pass

    info = error


class FakeConfig:
    state_path = ""

    @classmethod
    def get(cls, _section, option):
        return cls.state_path if option == "state_path" else f"{cls.state_path}/honeyfs"


def stub(name, **attributes):
    module = types.ModuleType(name)
    module.__dict__.update(attributes)
    return module


STUBS = {
    "twisted": stub("twisted"),
    "twisted.logger": stub("twisted.logger", Logger=FakeLogger),
    "cowrie": stub("cowrie"),
    "cowrie.core": stub("cowrie.core"),
    "cowrie.core.config": stub("cowrie.core.config", CowrieConfig=FakeConfig),
}


def load(name):
    spec = importlib.util.spec_from_file_location(name, COWRIE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, STUBS):
        spec.loader.exec_module(module)
    return module


files = load("account_files")
STUBS["cowrie.core"].account_files = files
auth = load("account_auth")
patch = load("account_auth_patch")


class AccountListTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "accounts.txt"
        FakeConfig.state_path = tmp.name
        auth.AccountList._fallback = None

    def login(self, user, password, src_ip="10.0.0.1"):
        return auth.AccountList().checklogin(user, password, src_ip)

    def test_the_answer_does_not_depend_on_the_source_or_the_history(self):
        self.file.write_text("# note\nroot:a:b\nadmin:x\n")
        for _ in range(50):
            self.assertFalse(self.login(b"root", b"wrong"))
        for src_ip in ("10.0.0.1", "10.0.0.2"):
            self.assertTrue(self.login(b"root", b"a:b", src_ip))
            self.assertTrue(self.login(b"admin", b"x", src_ip))
            self.assertFalse(self.login(b"admin", b"a:b", src_ip))
        self.assertFalse(self.login(b"nobody", b"x"))
        self.assertFalse(self.login(b"# note", b""))
        self.assertFalse(self.login(b"\xff", b"\xff"))

    def test_generated_once_private_and_editable(self):
        self.login(b"root", b"x")
        first = self.file.read_text()
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
        auth.AccountList._fallback = None
        self.login(b"root", b"x")
        self.assertEqual(self.file.read_text(), first)
        self.file.write_text("root:changed\n")
        self.assertTrue(self.login(b"root", b"changed"))

    def test_at_most_one_password_per_account(self):
        for _ in range(100):
            auth.AccountList._fallback = None
            self.file.unlink(missing_ok=True)
            accounts = auth.AccountList()
            for user, (_chance, passwords) in auth.CANDIDATES.items():
                hits = [p for p in passwords if accounts.checklogin(user.encode(), p.encode())]
                self.assertLessEqual(len(hits), 1)
            self.assertIn("root", accounts.accounts)

    def test_installations_differ(self):
        self.assertGreater(len({tuple(auth.generate().items()) for _ in range(50)}), 40)

    def test_an_unwritable_state_directory_keeps_one_answer(self):
        FakeConfig.state_path = "/proc/nonexistent"
        self.assertEqual(auth.AccountList().accounts, auth.AccountList().accounts)

    def test_a_damaged_file_is_left_alone(self):
        self.file.write_bytes(b"\xff\xfe")
        self.assertIn("root", auth.AccountList().accounts)
        self.assertEqual(self.file.read_bytes(), b"\xff\xfe")


class LoginPolicyTest(unittest.TestCase):
    RULE = """
calls = []
def admit(user, password, src_ip, accounts):
    calls.append((user, password, src_ip))
    accounts.clear()
    return password == "letmein"
"""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "accounts.txt"
        self.file.write_text("root:a\n")
        self.rule = Path(tmp.name) / "login_policy.py"
        FakeConfig.state_path = tmp.name
        auth.AccountList._policy = None
        self.owner = 0
        real = auth.os.fstat

        def fstat(fd):
            info = real(fd)
            return types.SimpleNamespace(
                st_mode=info.st_mode,
                st_uid=self.owner,
                st_ino=info.st_ino,
                st_mtime_ns=info.st_mtime_ns,
                st_size=info.st_size,
            )

        patcher = mock.patch.object(auth.os, "fstat", fstat)
        patcher.start()
        self.addCleanup(patcher.stop)

        etc = Path(tmp.name) / "honeyfs/etc"
        etc.mkdir(parents=True)
        (etc / "passwd").write_text(
            "root:x:0:0:root:/root:/bin/bash\nman:x:6:12::/:/usr/sbin/nologin\n"
        )
        (etc / "group").write_text("root:x:0:\nsudo:x:27:\n")
        self.appeared = []
        patcher = mock.patch.object(files, "appear", lambda *a: self.appeared.append(a[:2]))
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, text, mode=0o440):
        self.rule.unlink(missing_ok=True)
        self.rule.write_text(text)
        self.rule.chmod(mode)

    def login(self, user, password):
        return auth.AccountList().checklogin(user, password, "192.0.2.1")

    def test_an_admitted_account_stays_for_everybody_also_without_the_rule(self):
        self.write(self.RULE)
        self.assertFalse(self.login(b"pi", b"wrong"))
        self.assertTrue(self.login(b"pi", b"letmein"))
        self.rule.unlink()
        self.assertTrue(self.login(b"pi", b"letmein"))
        self.assertFalse(self.login(b"pi", b"wrong"))
        self.assertTrue(self.login(b"root", b"a"))
        self.assertEqual(self.appeared, [("pi", "letmein")])

    def test_rules_that_decide_themselves(self):
        self.write("""
def decide(user, password, src_ip, accounts):
    if password == "fault":
        raise ValueError
    ok = password == "letmein"
    return {"accept": ok, "names": [(user, "h")], "record": {"signin_n": 3, "username": "x"}}
""")
        login = auth.AccountList()
        self.assertTrue(login.checklogin(b"pi", b"letmein", "192.0.2.1"))
        self.assertEqual((login.names, login.record), ([("pi", "h")], {"signin_n": 3}))
        for user, password in ((b"pi", b"wrong"), (b"pi", b"fault"), (b"a:b", b"letmein")):
            login = auth.AccountList()
            self.assertFalse(login.checklogin(user, password, "192.0.2.1"))
            self.assertEqual(login.names, [])
        login = auth.AccountList()
        self.assertTrue(login.checklogin(b"root", b"a", "192.0.2.1"))
        self.assertEqual((login.names, login.record), ([], {}))
        self.assertEqual(self.file.read_text(), "root:a\n")
        self.assertEqual(self.appeared, [])

    def test_a_fault_in_the_decoys_files_never_stops_the_login(self):
        self.write(self.RULE)
        for user, fault in ((b"one", IndexError), (b"two", ValueError), (b"three", OSError)):
            with self.subTest(fault), mock.patch.object(files, "appear", side_effect=fault):
                self.assertTrue(self.login(user, b"letmein"))
            self.assertTrue(self.login(user, b"letmein"))

    def test_an_existing_password_never_changes(self):
        self.write(self.RULE)
        self.assertFalse(self.login(b"root", b"letmein"))
        self.assertTrue(self.login(b"root", b"a"))
        self.assertEqual(self.file.read_text(), "root:a\n")

    def test_every_login_reaches_the_rule(self):
        self.write(self.RULE)
        self.login(b"root", b"a")
        self.login(b"x", b"y")
        self.assertEqual(
            auth.AccountList._policy[1].calls, [("root", "a", "192.0.2.1"), ("x", "y", "192.0.2.1")]
        )

    def test_only_a_file_of_root_counts(self):
        self.write(self.RULE)
        self.owner = 2000
        self.assertFalse(self.login(b"pi", b"letmein"))
        self.owner = 0
        self.write(self.RULE, mode=0o664)
        self.assertFalse(self.login(b"pi", b"letmein"))
        elsewhere = self.rule.with_name("elsewhere.py")
        elsewhere.write_text(self.RULE)
        self.rule.unlink()
        self.rule.symlink_to(elsewhere)
        self.assertFalse(self.login(b"pi", b"letmein"))

    def test_a_broken_rule_leaves_the_accounts_working(self):
        for text in ("this is not python", "admit = None", "def admit(*a): raise ValueError"):
            with self.subTest(text):
                self.write(text)
                self.assertTrue(self.login(b"root", b"a"))
                self.assertFalse(self.login(b"pi", b"letmein"))

    def test_what_the_file_cannot_hold_is_not_added(self):
        self.write("def admit(*a): return True")
        for user, password in (
            (b"a:b", b"x"),
            (b"#a", b"x"),
            (b"a\nroot", b"x"),
            (b"a", b"x\nroot:y"),
            (b"a", "x\u2028root:y".encode()),
            (b"", b"x"),
            (b"a", b""),
            (b"a" * 33, b"x"),
            (b"a", b"x" * 65),
            ("\u00e4".encode(), b"x"),
            (b"man", b"x"),
            (b"sudo", b"x"),
        ):
            with self.subTest(user=user, password=password):
                self.assertFalse(self.login(user, password))
        self.assertEqual(self.file.read_text(), "root:a\n")

    def test_the_number_of_accounts_is_limited(self):
        self.write("def admit(*a): return True")
        for number in range(auth.MAX_ACCOUNTS + 10):
            self.login(b"u%d" % number, b"x")
        self.assertEqual(len(auth.AccountList().accounts), auth.MAX_ACCOUNTS)


class PatchTest(unittest.TestCase):
    def test_exposes_the_class_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            core = Path(tmp)
            (core / "auth.py").write_text("class AuthRandom:\n    pass\n")
            patch.apply_patch(COWRIE / "account_auth.py", core)
            self.assertIn("already", patch.apply_patch(COWRIE / "account_auth.py", core))
            self.assertEqual((core / "auth.py").read_text().count(patch.IMPORT), 1)
            self.assertTrue((core / "account_auth.py").is_file())
            self.assertTrue((core / "account_files.py").is_file())

    def test_a_changed_upstream_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "auth.py").write_text("something else\n")
            with self.assertRaises(SystemExit):
                patch.apply_patch(COWRIE / "account_auth.py", Path(tmp))


if __name__ == "__main__":
    unittest.main()
