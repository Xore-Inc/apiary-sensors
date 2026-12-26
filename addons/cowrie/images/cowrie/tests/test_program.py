#!/usr/bin/env python3
"""Test cowrie/program.py on headers made here; no real program is used.

Usage: python addons/cowrie/images/cowrie/tests/test_program.py
"""

import importlib.util
import struct
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "program", Path(__file__).resolve().parents[1] / "program.py"
)
program = importlib.util.module_from_spec(spec)
spec.loader.exec_module(program)

X64, X86, ARM, MIPS, MIPSEL = (2, 1, 62), (1, 1, 3), (1, 1, 40), (1, 2, 8), (1, 1, 8)


def elf(machine, interpreter=b"", kind=2):
    """The smallest file with this header, one load entry and maybe a loader."""
    bits, order, number = machine
    o, wide = "<" if order == 1 else ">", bits == 2
    head, entry = (64, 56) if wide else (52, 32)
    count = 2 if interpreter else 1
    data = head + entry * count
    ident = b"\x7fELF" + bytes([bits, order, 1]) + bytes(9)
    fields = (kind, number, 1, 0, head, 0, 0, head, entry, count, 0, 0, 0)
    out = ident + struct.pack(o + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"), *fields)
    rows = [(1, 0, 0)] + ([(3, data, len(interpreter))] if interpreter else [])
    for what, offset, size in rows:
        if wide:
            out += struct.pack(o + "IIQQQQQQ", what, 0, offset, 0, 0, size, size, 1)
        else:
            out += struct.pack(o + "IIIIIIII", what, offset, 0, 0, size, size, 0, 1)
    return out + interpreter


class ProgramTest(unittest.TestCase):
    def outcome(self, target, here, present=()):
        return program.start(target, elf(here), lambda path: path in present)

    def test_only_a_program_for_this_processor_starts(self):
        for here in (X64, ARM, MIPS, MIPSEL):
            for target in (X64, X86, ARM, MIPS, MIPSEL):
                fits = target == here or (target, here) == (X86, X64)
                with self.subTest(here=here, target=target):
                    self.assertEqual(
                        self.outcome(elf(target, kind=3), here),
                        program.STARTS if fits else program.REFUSED,
                    )

    def test_a_program_needs_its_loader(self):
        for machine in (X64, X86, ARM, MIPS):
            here = X64 if machine == X86 else machine
            target = elf(machine, b"/lib/ld.so\0")
            with self.subTest(machine):
                self.assertEqual(self.outcome(target, here), program.NO_LOADER)
                self.assertEqual(self.outcome(target, here, ["/lib/ld.so"]), program.STARTS)

    def test_broken_files_are_refused(self):
        whole = elf(X64, b"/lib/ld.so\0")
        for cut in range(len(whole)):
            self.assertEqual(self.outcome(whole[:cut], X64), program.REFUSED)
        self.assertEqual(self.outcome(elf(X64, kind=1), X64), program.REFUSED)
        huge = bytearray(elf(X64))
        huge[32:40] = b"\xff" * 8
        self.assertEqual(self.outcome(bytes(huge), X64), program.REFUSED)


if __name__ == "__main__":
    unittest.main()
