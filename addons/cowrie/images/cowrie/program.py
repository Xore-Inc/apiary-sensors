"""What a kernel does when a visitor starts a downloaded program.

Nothing is run. The program's own header says which processor it was built for;
if that is the processor of the decoy, the start succeeds and prints nothing,
as a program does that goes to the background. Until now every program ended in
"Exec format error", which a real machine only says to foreign ones.

Installed as cowrie.shell.program by program_patch.py.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from typing import Any

STARTS, NO_LOADER, REFUSED = "starts", "no loader", "refused"
X86, X86_64 = (1, 1, 3), (2, 1, 62)
EXECUTABLE, SHARED, INTERPRETER = 2, 3, 3
BEGINNING, LONGEST_PATH = 1 << 20, 4096


def beginning(fs: Any, path: str) -> bytes:
    """The part of a file that is looked at; a stored one can be of any size."""
    from cowrie.shell.fs import A_REALFILE

    node = fs.getfile(path)
    if node is not None and node[A_REALFILE]:
        with open(node[A_REALFILE], "rb") as stored:
            return stored.read(BEGINNING)
    contents: bytes = fs.file_contents(path)
    return contents[:BEGINNING]


def machine(header: bytes) -> tuple[int, int, int] | None:
    """(word size, byte order, processor) of an ELF file, None if it is none."""
    if len(header) < 52 or header[:4] != b"\x7fELF" or header[4] not in (1, 2):
        return None
    if header[5] not in (1, 2):
        return None
    order = "<" if header[5] == 1 else ">"
    return header[4], header[5], struct.unpack_from(f"{order}H", header, 18)[0]


def loader(program: bytes) -> str | None:
    """The loader a program names, "" without one, None if its header is broken."""
    order = "<" if program[5] == 1 else ">"
    wide = program[4] == 2
    try:
        kind = struct.unpack_from(f"{order}H", program, 16)[0]
        table = struct.unpack_from(
            f"{order}Q" if wide else f"{order}I", program, 32 if wide else 28
        )
        size, count = struct.unpack_from(f"{order}HH", program, 54 if wide else 42)
        if kind not in (EXECUTABLE, SHARED) or size != (56 if wide else 32) or not count:
            return None
        named = ""
        for entry in range(table[0], table[0] + size * count, size):
            if struct.unpack_from(f"{order}I", program, entry)[0] != INTERPRETER:
                struct.unpack_from(f"{size}x", program, entry)
                continue
            start, length = (
                (
                    struct.unpack_from(f"{order}Q", program, entry + 8)[0],
                    struct.unpack_from(f"{order}Q", program, entry + 32)[0],
                )
                if wide
                else (
                    struct.unpack_from(f"{order}I", program, entry + 4)[0],
                    struct.unpack_from(f"{order}I", program, entry + 16)[0],
                )
            )
            if length > LONGEST_PATH:
                return None
            text = program[start : start + length]
            if not text or len(text) != length:
                return None
            named = text.rstrip(b"\0").decode("latin-1")
        return named
    except (struct.error, OverflowError):
        return None


def start(program: bytes, own: bytes, exists: Callable[[str], bool]) -> str:
    """What starting `program` leads to, where `own` is one of the decoy's programs."""
    if program == own:
        return STARTS
    target, here = machine(program), machine(own)
    if target is None or not (target == here or (target == X86 and here == X86_64)):
        return REFUSED
    named = loader(program)
    if named is None:
        return REFUSED
    return STARTS if not named or exists(named) else NO_LOADER
