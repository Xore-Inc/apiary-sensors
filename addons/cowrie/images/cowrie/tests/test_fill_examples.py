#!/usr/bin/env python3
"""Test cowrie/bin/fill-examples.py on the files the image really ships.

Usage: python addons/cowrie/images/cowrie/tests/test_fill_examples.py
"""

import importlib.util
import shutil
import tempfile
import unittest
from pathlib import Path

COWRIE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("fill_examples", COWRIE / "bin/fill-examples.py")
examples = importlib.util.module_from_spec(spec)
spec.loader.exec_module(examples)


class FillExamplesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def filled(self, name, key):
        """The shipped files after a start, as {path: text}."""
        target = self.root / name
        shutil.copytree(COWRIE / "honeyfs", target)
        self.assertGreater(examples.fill(target, key), 0)
        self.assertEqual(examples.fill(target, key), 0)
        return {
            path.relative_to(target): path.read_bytes()
            for path in target.rglob("*")
            if path.is_file()
        }

    def test_no_sample_is_left_and_only_samples_change(self):
        for path, data in self.filled("a", b"a" * 32).items():
            before = (COWRIE / "honeyfs" / path).read_bytes().splitlines()
            after = data.splitlines()
            self.assertNotIn(examples.SAMPLE.encode(), data)
            self.assertEqual(len(before), len(after))
            for old, new in zip(before, after, strict=True):
                if examples.SAMPLE.encode() not in old:
                    self.assertEqual(old, new)

    def test_the_same_again_after_an_image_change_and_other_values_elsewhere(self):
        first = self.filled("a", b"a" * 32)
        self.assertEqual(self.filled("b", b"a" * 32), first)
        self.assertNotEqual(self.filled("c", b"b" * 32), first)
        self.assertNotEqual(
            examples.value_for(b"a" * 32, "x:ONE"), examples.value_for(b"a" * 32, "x:TWO")
        )

    def test_every_form_of_a_line_gets_its_own_value(self):
        s, key = examples.SAMPLE, b"a" * 32
        text = (
            f"ONE={s}\r\n  two: '{s}'\n"
            f'{{"three": "{s}", "four": "{s}"}}\n'
            f"URL=db://user:{s}@host\n{s}\n{s} {s}\n"
        )
        done = examples.own_values(text, "x", key)
        self.assertNotIn(s, done)
        values = [
            examples.value_for(key, f"x:{name}")
            for name in ("ONE", "two", "three", "four", "URL", "line 5.1", "line 6.1", "line 6.2")
        ]
        self.assertEqual(len(set(values)), 8)
        for value in values:
            self.assertEqual(done.count(value), 1)
            done = done.replace(value, s)
        self.assertEqual(done, text)

    def test_key_is_made_once_and_private(self):
        path = self.root / "key"
        key = examples.installation_key(path)
        self.assertEqual(examples.installation_key(path), key)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_a_file_of_the_installation_never_stops_the_start(self):
        (self.root / "opt").mkdir()
        odd = self.root / "opt/x"
        odd.write_bytes(b"\xff KEY\n" + examples.SAMPLE.encode() + b"\n")
        examples.fill(self.root, b"a" * 32)
        self.assertTrue(odd.read_bytes().startswith(b"\xff KEY\n"))
        self.assertNotIn(examples.SAMPLE.encode(), odd.read_bytes())


if __name__ == "__main__":
    unittest.main()
