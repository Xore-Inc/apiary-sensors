#!/usr/bin/env python3
"""Run inside the image build: what a visitor sees when starting a program."""

import os
import sys
import tempfile
import unittest

WORK = tempfile.mkdtemp()
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = WORK
os.environ["COWRIE_HONEYPOT_STATE_PATH"] = WORK
os.environ["COWRIE_SHELL_FILESYSTEM"] = "/cowrie/cowrie-git/fs.pickle.dist"
os.chdir("/cowrie/cowrie-git")

from cowrie.core.resources import read_data_bytes  # noqa: E402
from cowrie.shell.fs import A_REALFILE  # noqa: E402
from cowrie.shell.protocol import HoneyPotInteractiveProtocol  # noqa: E402
from cowrie.test.fake_server import FakeAvatar, FakeServer  # noqa: E402
from cowrie.test.fake_transport import FakeTransport  # noqa: E402

LOADER = b"/lib64/ld-linux-x86-64.so.2\0"


class StartingPrograms(unittest.TestCase):
    def setUp(self) -> None:
        self.shell = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.terminal = FakeTransport("", "31337")
        self.shell.makeConnection(self.terminal)
        self.addCleanup(self.shell.connectionLost)

    def run_file(self, contents: bytes) -> bytes:
        stored = os.path.join(WORK, "x")
        with open(stored, "wb") as out:
            out.write(contents)
        self.shell.lineReceived(b"cd /tmp; echo > x; chmod 755 x")
        self.shell.fs.getfile("/tmp/x")[A_REALFILE] = stored
        self.terminal.clear()
        self.shell.lineReceived(b"./x; echo =$?")
        return self.terminal.value()

    def program(self, name: str, loader: bytes = b"") -> bytes:
        """The header of one of the decoy's programs, changed so that it is not the same file."""
        data = bytearray(read_data_bytes("arch", name))
        if loader:
            data[64:68] = b"\x03\0\0\0"
            data[72:80] = len(data).to_bytes(8, "little")
            data[96:104] = len(loader).to_bytes(8, "little")
        return bytes(data) + (loader or b"\0")

    def test_programs(self) -> None:
        for title, contents, error, code in (
            ("own processor", self.program("linux-x64-lsb"), b"", 0),
            ("own loader", self.program("linux-x64-lsb", LOADER), b"", 0),
            ("other loader", self.program("linux-x64-lsb", b"/lib/x.so\0"), b"No such file", 127),
            ("32 bit", self.program("linux-x86-lsb"), b"", 0),
            ("other processor", self.program("linux-arm-lsb"), b"Exec format error", 126),
            ("very large", self.program("linux-x64-lsb") + bytes(2 << 20), b"", 0),
            ("long loader", self.program("linux-x64-lsb", b"/x" * 2049), b"Exec format", 126),
            ("cut off", b"\x7fELF\x02\x01", b"Exec format error", 126),
            ("a script", b"echo hello\n", b"hello", 0),
        ):
            with self.subTest(title):
                output = self.run_file(contents)
                self.assertIn(b"=%d" % code, output)
                self.assertIn(error, output)
                if not error:
                    self.assertTrue(output.startswith(b"=0"), output)


if __name__ == "__main__":
    sys.exit(not unittest.main(exit=False).result.wasSuccessful())
