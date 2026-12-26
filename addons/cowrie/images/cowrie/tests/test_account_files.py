#!/usr/bin/env python3
"""Test cowrie/account_files.py: every account exists in the decoy's own files,
at start and when it is added while cowrie runs; sync-fs.py gives it its home.

Usage: python addons/cowrie/images/cowrie/tests/test_account_files.py
"""

import importlib.util
import os
import pickle
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

COWRIE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("account_files", COWRIE / "account_files.py")
files = importlib.util.module_from_spec(spec)
spec.loader.exec_module(files)

USERS = """root:x:0:0:root:/root:/bin/bash
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
deploy:x:1000:1000:Deploy:/home/deploy:/bin/bash
"""
GROUPS = """root:x:0:
sudo:x:27:deploy
deploy:x:1000:
docker:x:1001:deploy
"""
LOCKED = """root:!:19722:0:99999:7:::
man:*:19722:0:99999:7:::
deploy:!:19722:0:99999:7:::
"""


class AccountFilesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.honeyfs = Path(tmp.name) / "honeyfs"
        self.dist = Path(tmp.name) / "dist"
        skeleton = Path(tmp.name) / "skel"
        for folder in (self.honeyfs / "etc", skeleton):
            folder.mkdir(parents=True)
        for name, text in (("passwd", USERS), ("group", GROUPS), ("shadow", LOCKED)):
            (self.honeyfs / "etc" / name).write_text(text)
        (skeleton / ".profile").write_text("# profile\n")
        patcher = mock.patch.object(files, "SKELETON", skeleton)
        patcher.start()
        self.addCleanup(patcher.stop)

    def lines(self, name):
        return (self.honeyfs / "etc" / name).read_text().splitlines()

    def test_the_hash_is_the_one_openssl_makes(self):
        # openssl passwd -6 -salt abcdEFGH12345678 letmein
        self.assertEqual(
            files.sha512_crypt("letmein", "abcdEFGH12345678"),
            "$6$abcdEFGH12345678$D7PRWdzXNoiAbYn80tFA1VRdEoMy5bv37jZh.5V9JrcAQzyjadNt44782V3JuTh.fkBDAk7l4rRC.oScziaj90",
        )

    def test_new_accounts_get_free_numbers_and_a_home(self):
        accounts = {"root": "a", "guest": "b", "deploy": "c", "pi": "d"}
        self.assertEqual(files.settle(accounts, self.honeyfs), ["guest", "pi"])
        self.assertEqual(self.lines("passwd")[:3], USERS.splitlines())
        self.assertEqual(
            self.lines("passwd")[3:],
            ["guest:x:1002:1002::/home/guest:/bin/bash", "pi:x:1003:1003::/home/pi:/bin/bash"],
        )
        self.assertEqual(self.lines("group")[4:], ["guest:x:1002:", "pi:x:1003:"])
        for user, password in accounts.items():
            line = next(x for x in self.lines("shadow") if x.startswith(user + ":"))
            self.assertTrue(files.matches(line, password))
            self.assertEqual(line.count(":"), 8)
        self.assertEqual((self.honeyfs / "home/pi/.profile").read_text(), "# profile\n")

    def test_a_second_start_changes_nothing(self):
        accounts = {"root": "a", "guest": "b"}
        files.settle(accounts, self.honeyfs)
        first = [self.lines(name) for name in ("passwd", "group", "shadow")]
        self.assertEqual(files.settle(accounts, self.honeyfs), [])
        self.assertEqual([self.lines(n) for n in ("passwd", "group", "shadow")], first)

    def test_system_names_are_no_sign_in_names(self):
        for user, fits in (
            ("root", True),
            ("deploy", True),
            ("pi", True),
            ("man", False),
            ("sudo", False),
            ("a b", False),
            ("../x", False),
        ):
            with self.subTest(user):
                self.assertIs(files.may_sign_in(user, self.honeyfs), fits)
        files.settle({"sudo": "x", "../x": "y"}, self.honeyfs)
        self.assertEqual(self.lines("passwd"), USERS.splitlines())
        self.assertFalse((self.honeyfs / "home").exists())

    def sync(self):
        """As entrypoint.sh does it; the image itself ships only /etc here."""
        shutil.copytree(self.honeyfs / "etc", self.dist / "etc", dirs_exist_ok=True)
        pickled = self.honeyfs.parent / "fs.pickle"
        subprocess.run(
            [sys.executable, COWRIE / "bin/sync-fs.py", pickled, self.honeyfs, self.dist],
            check=True,
            capture_output=True,
        )
        return pickle.loads(pickled.read_bytes())  # noqa: S301 - written just now

    def test_an_added_account_looks_like_one_from_the_start(self):
        files.settle({"guest": "b"}, self.honeyfs)
        tree = self.sync()
        module = types.ModuleType("cowrie.core.honeyfs")
        module.get_tree = lambda: tree
        stubs = {n: types.ModuleType(n) for n in ("cowrie", "cowrie.core")}
        with mock.patch.dict(sys.modules, {**stubs, "cowrie.core.honeyfs": module}):
            files.appear("pi", "d", self.honeyfs)
            files.appear("pi", "d", self.honeyfs)
        homes = files.child(tree, "home")[7]
        self.assertEqual([entry[0] for entry in homes], ["guest", "pi"])
        self.assertEqual(homes[1][2:4], [1003, 1003])
        size = (self.honeyfs / "etc/passwd").stat().st_size
        self.assertEqual(files.child(files.child(tree, "etc"), "passwd")[4], size)
        again = files.child(self.sync(), "home")[7]
        self.assertEqual(again, homes)

    def test_a_file_of_the_installation_keeps_its_date(self):
        files.settle({"guest": "b"}, self.honeyfs)
        notes = self.honeyfs / "home/guest/notes"
        notes.write_text("x")
        os.utime(notes, (1_790_000_000, 1_790_000_000))
        for _ in range(2):
            tree = self.sync()
            guest = files.child(files.child(tree, "home"), "guest")
            self.assertEqual(files.child(guest, "notes")[6], 1_790_000_000)
            self.assertEqual(files.child(guest, ".profile")[6], files.SET_UP)
            self.assertEqual(files.child(files.child(tree, "etc"), "passwd")[6], files.SET_UP)


if __name__ == "__main__":
    unittest.main()
