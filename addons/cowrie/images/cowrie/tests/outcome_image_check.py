#!/usr/bin/env python3
"""Drive the patched cowrie itself: how sessions end and what downloads record.

Runs inside the image build (Dockerfile), where cowrie and Twisted are
installed; it uses upstream's own test helpers and talks to servers on
loopback only. The name keeps it out of tools/test.sh, whose plain Python has
neither.

Usage, in a cowrie checkout: python outcome_image_check.py
"""

import copy
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

WORK = tempfile.mkdtemp(prefix="outcome-")
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = WORK
os.environ["COWRIE_HONEYPOT_STATE_PATH"] = WORK
os.environ["COWRIE_HONEYPOT_TTYLOG"] = "false"
os.environ["COWRIE_SHELL_FILESYSTEM"] = os.environ.get("FS_PICKLE", "fs.pickle.dist")

from cowrie.commands import curl, ftpget, tftp, wget  # noqa: E402
from cowrie.core import artifact, download, honeyfs  # noqa: E402
from cowrie.core.events import EventDispatcher, EventLog  # noqa: E402
from cowrie.core.rate_limiter import RateLimiter  # noqa: E402
from cowrie.shell.protocol import (  # noqa: E402
    HoneyPotExecProtocol,
    HoneyPotInteractiveProtocol,
)
from cowrie.ssh.transport import HoneyPotSSHTransport  # noqa: E402
from cowrie.telnet.transport import CowrieTelnetTransport  # noqa: E402
from cowrie.test.eventcapture import CaptureSink, capture_events  # noqa: E402
from cowrie.test.fake_server import FakeAvatar, FakeServer  # noqa: E402
from cowrie.test.fake_transport import FakeTransport  # noqa: E402
from cowrie.test.reactorpump import pump  # noqa: E402
from cowrie.test.test_tftp import MockTFTPServer  # noqa: E402
from twisted.conch.ssh import transport as ssh  # noqa: E402
from twisted.internet import defer, reactor, task  # noqa: E402
from twisted.internet.address import IPv4Address  # noqa: E402
from twisted.internet.protocol import Factory, Protocol  # noqa: E402
from twisted.internet.testing import StringTransport  # noqa: E402

STORED = "cowrie.session.file_download"
FAILED = "cowrie.session.file_download.failed"
BODY = b"#!/bin/sh\necho hello\n"


def answer(status: str, body: bytes = b"", *headers: str) -> bytes:
    head = [f"HTTP/1.1 {status}", f"Content-Length: {len(body)}", "Connection: close", *headers]
    return "\r\n".join(head).encode() + b"\r\n\r\n" + body


class WebServer(Protocol):
    def dataReceived(self, data: bytes) -> None:
        path = data.split(b" ")[1].decode()
        port = self.transport.getHost().port
        self.transport.write(
            {
                "/file": answer("200 OK", BODY),
                "/empty": answer("200 OK"),
                "/moved": answer("302 Found", b"<html>moved</html>", "Location: /file"),
                "/away": answer("302 Found", b"", f"Location: http://blocked.test:{port}/x"),
            }[path]
        )
        self.transport.loseConnection()


def allow(address: str) -> defer.Deferred:
    return defer.succeed(None if address == "blocked.test" else "127.0.0.1")


class Downloads(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tree = copy.deepcopy(honeyfs.get_tree())

    def setUp(self) -> None:
        self.shell = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.terminal = FakeTransport("", "31337")
        self.shell.makeConnection(self.terminal)
        self.events = capture_events(self.shell)
        self.terminal.clear()
        unlimited = RateLimiter(enabled=False)
        for target, name, value in (
            (download, "resolve_allowed", allow),
            (ftpget, "resolve_allowed", allow),
            (curl, "communication_allowed", lambda h: defer.succeed(h != "blocked.test")),
            (wget, "communication_allowed", lambda h: defer.succeed(h != "blocked.test")),
            (tftp, "communication_allowed", lambda h: defer.succeed(True)),
            (curl, "curl_rate_limiter", unlimited),
            (wget, "wget_rate_limiter", unlimited),
            (tftp, "tftp_rate_limiter", unlimited),
        ):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        factory = Factory.forProtocol(WebServer)
        listener = reactor.listenTCP(0, factory, interface="127.0.0.1")
        self.addCleanup(listener.stopListening)
        self.port = listener.getHost().port

    def tearDown(self) -> None:
        self.shell.connectionLost()
        self.assertTrue(honeyfs.get_tree() == self.tree, "a download changed the shared tree")

    def outcome(self, line: str) -> dict:
        """Type a line and return the one download event it leaves."""
        self.shell.lineReceived(line.encode())
        found = pump(lambda: [e for e in self.events if e["eventid"] in (STORED, FAILED)])
        self.assertTrue(found, line)
        pump(lambda: len(self.shell.cmdstack) == 1)
        self.assertEqual(len(self.shell.cmdstack), 1, "the prompt did not come back")
        events = [e for e in self.events if e["eventid"] in (STORED, FAILED)]
        self.assertEqual(len(events), 1, events)
        return events[0]

    def contents(self, name: str) -> bytes:
        return self.shell.fs.file_contents(f"/root/{name}")

    def url(self, path: str) -> str:
        return f"http://files.test:{self.port}/{path}"

    def test_file_is_stored(self) -> None:
        for line in ("wget -q {} -O got", "curl -s -o got {}"):
            with self.subTest(line):
                self.events.clear()
                event = self.outcome(line.format(self.url("file")))
                self.assertEqual(event["eventid"], STORED)
                self.assertTrue((Path(WORK) / event["shasum"]).is_file())
                self.assertEqual(self.contents("got"), BODY)

    def test_followed_redirect_to_a_file_is_stored(self) -> None:
        self.assertEqual(self.outcome(f"wget -q {self.url('moved')} -O got")["eventid"], STORED)
        self.assertEqual(self.contents("got"), BODY)

    def test_empty_answer_is_a_failure_and_the_visitor_has_an_empty_file(self) -> None:
        for line in ("wget -q {} -O got", "curl -s -o got {}"):
            with self.subTest(line):
                self.events.clear()
                event = self.outcome(line.format(self.url("empty")))
                self.assertEqual((event["eventid"], event["error"]), (FAILED, download.NO_DATA))
                self.assertNotIn("shasum", event)
                self.assertEqual(self.contents("got"), b"")

    def test_redirect_page_is_a_failure_and_not_stored(self) -> None:
        before = set(os.listdir(WORK))
        event = self.outcome(f"curl -s -o got {self.url('moved')}")
        self.assertEqual(event["eventid"], FAILED)
        self.assertEqual(event["error"], "redirect (HTTP 302) to /file, not followed")
        self.assertEqual(self.contents("got"), b"<html>moved</html>")
        self.assertEqual(set(os.listdir(WORK)), before)

    def test_a_kept_page_is_limited_and_belongs_to_this_session(self) -> None:
        shared = self.shell.fs.fs
        with patch.object(artifact, "MAX_KEPT_PAGE", 6):
            self.outcome(f"curl -s -o got {self.url('moved')}")
        self.assertEqual(self.contents("got"), b"<html>")
        self.assertEqual(self.shell.fs.getfile("/root/got")[4], 6)
        self.assertIsNot(self.shell.fs.fs, shared)
        self.shell.fs.fs, self.shell.fs._private_fs = shared, False
        self.assertFalse(self.shell.fs.exists("/root/got"))

    def test_redirect_to_a_blocked_address_is_a_failure(self) -> None:
        event = self.outcome(f"wget -q {self.url('away')} -O got")
        self.assertEqual(event["eventid"], FAILED)
        self.assertEqual(event["error"], "blocked address for host blocked.test")

    def test_what_is_not_fetched_is_recorded(self) -> None:
        full = SimpleNamespace(check=lambda host: False)
        for line, module, limiter in (
            ("wget http://files.test/x", wget, "wget_rate_limiter"),
            ("curl http://files.test/x", curl, "curl_rate_limiter"),
            ("tftp -g -r x 127.0.0.1", tftp, "tftp_rate_limiter"),
            ("ftpget files.test x x", ftpget, "ftpget_rate_limiter"),
        ):
            with self.subTest(line), patch.object(module, limiter, full):
                self.events.clear()
                self.assertEqual(self.outcome(line)["error"], download.NOT_FETCHED_LIMIT)
        for line in (
            "wget http://blocked.test/x",
            "curl http://blocked.test/x",
            "ftpget blocked.test x x",
        ):
            with self.subTest(line):
                self.events.clear()
                self.assertEqual(self.outcome(line)["error"], download.NOT_FETCHED_ADDRESS)

    def tftp(self, content: bytes) -> dict:
        server = reactor.listenUDP(0, MockTFTPServer(content), interface="127.0.0.1")
        self.addCleanup(server.stopListening)
        return self.outcome(f"tftp -g -r got 127.0.0.1:{server.getHost().port}")

    def test_tftp_transfers_a_file_of_several_blocks(self) -> None:
        content = bytes(range(256)) * 5
        self.assertEqual(self.tftp(content)["eventid"], STORED)
        self.assertEqual(self.contents("got"), content)

    def test_tftp_empty_file_is_a_failure(self) -> None:
        event = self.tftp(b"")
        self.assertEqual((event["eventid"], event["error"]), (FAILED, download.NO_DATA))

    def test_ftpget_empty_file_is_a_failure_without_an_error_on_screen(self) -> None:
        def nothing(command: ftpget.Command_ftpget) -> defer.Deferred:
            command.receiver = None
            return defer.succeed(None)

        with patch.object(ftpget.Command_ftpget, "ftp_download_async", nothing):
            event = self.outcome("ftpget files.test got got")
        self.assertEqual((event["eventid"], event["error"]), (FAILED, download.NO_DATA))
        self.assertNotIn(b"ftpget:", self.terminal.value())
        self.assertEqual(self.contents("got"), b"")


class EndReasons(unittest.TestCase):
    def setUp(self) -> None:
        self.sink = CaptureSink()
        self.dispatcher = EventDispatcher([self.sink], logmsg=lambda *a, **k: None)
        self.log = EventLog(self.dispatcher, session="s", protocol="t", src_ip="192.0.2.1")

    def reason(self) -> str:
        events = [e for e in self.sink.events if e["eventid"] == "cowrie.session.closed"]
        self.assertEqual(len(events), 1)
        return events[0]["end_reason"]

    def test_client_unless_something_else_is_known(self) -> None:
        self.log.session_closed(1)
        self.assertEqual(self.reason(), "client")

    def test_first_cause_counts_also_from_a_channel(self) -> None:
        self.log.child(channel=1).ending("idle")
        self.log.ending("finished")
        self.log.session_closed(1, "limit")
        self.assertEqual(self.reason(), "idle")

    def test_another_shell_on_the_connection_starts_afresh(self) -> None:
        self.log.ending("finished")
        self.log.child(channel=2).going_on()
        self.log.session_closed(1)
        self.assertEqual(self.reason(), "client")

    def test_restart(self) -> None:
        self.dispatcher.shutting_down()
        self.log.session_closed(1)
        self.assertEqual(self.reason(), "restart")

    def shell(self, protocol) -> None:
        protocol.makeConnection(FakeTransport("", "31337"))
        protocol.events = self.log
        self.addCleanup(protocol.connectionLost)

    def test_shell_idle(self) -> None:
        shell = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.shell(shell)
        shell.timeoutConnection()
        self.log.session_closed(1)
        self.assertEqual(self.reason(), "idle")

    def test_shell_exit(self) -> None:
        shell = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.shell(shell)
        shell.lineReceived(b"exit")
        self.log.session_closed(1)
        self.assertEqual(self.reason(), "finished")

    def test_command_past_its_time(self) -> None:
        command = HoneyPotExecProtocol(FakeAvatar(FakeServer()), b"sleep 100")
        self.shell(command)
        command.timeoutConnection()
        self.log.session_closed(1)
        self.assertEqual(self.reason(), "limit")

    def transport(self, kind, act) -> str:
        tac = SimpleNamespace(dispatcher=self.dispatcher)
        connection = kind()
        connection.factory = SimpleNamespace(tac=tac, starttime=0, options={}, sessions={})
        connection.ourVersionString = b"SSH-2.0-test"
        connection.supportedVersions = (b"2.0",)
        here, there = (IPv4Address("TCP", "192.0.2.1", port) for port in (22, 40000))
        connection.makeConnection(StringTransport(here, there))
        act(connection)
        connection.connectionLost()
        return self.reason()

    def test_time_to_sign_in(self) -> None:
        for kind in (HoneyPotSSHTransport, CowrieTelnetTransport):
            with self.subTest(kind.__name__):
                self.sink.events.clear()
                self.assertEqual(self.transport(kind, lambda c: c.timeoutConnection()), "limit")

    def test_visitor_leaves(self) -> None:
        for kind in (HoneyPotSSHTransport, CowrieTelnetTransport):
            with self.subTest(kind.__name__):
                self.sink.events.clear()
                self.assertEqual(self.transport(kind, lambda c: None), "client")

    def test_not_the_protocol(self) -> None:
        for kind, data in (
            (HoneyPotSSHTransport, b"GET / HTTP/1.0\r\n\r\n"),
            (HoneyPotSSHTransport, b"SSH-1.5-x\r\n"),
            (CowrieTelnetTransport, b"\xff\x01"),
        ):
            with self.subTest(data):
                self.sink.events.clear()
                act = lambda c, data=data: c.dataReceived(data)  # noqa: E731
                self.assertEqual(self.transport(kind, act), "protocol")

    def test_too_many_tries(self) -> None:
        code = ssh.DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE
        act = lambda c: c.sendDisconnect(code, b"too many bad auths")  # noqa: E731
        self.assertEqual(self.transport(HoneyPotSSHTransport, act), "limit")

    def timed(self, kind, signed_in: bool, silent_after: float) -> tuple[float, str]:
        """How long a connection lasts whose visitor sends something every 50
        seconds until `silent_after`, and the reason recorded."""
        clock = task.Clock()
        lasted: list[float] = []

        def act(connection) -> None:
            connection.transport.loseConnection = lambda: lasted.append(clock.seconds())
            if signed_in:
                connection._signed_in = True
                connection.setTimeout(300)
            while not lasted:
                clock.advance(1)
                if clock.seconds() % 50 == 0 and clock.seconds() <= silent_after:
                    connection.dataReceived(b"")

        with (
            patch.object(kind, "callLater", lambda _self, *call: clock.callLater(*call)),
            patch("time.time", clock.seconds),
        ):
            reason = self.transport(kind, act)
        return lasted[0], reason

    def test_silence_ends_a_session_and_not_its_age(self) -> None:
        for kind in (HoneyPotSSHTransport, CowrieTelnetTransport):
            for signed_in, silent_after, expected in (
                (False, 9999, (120, "limit")),
                (True, 0, (300, "idle")),
                (True, 1000, (1300, "idle")),
                (True, 99999, (3850, "limit")),
            ):
                with self.subTest(kind.__name__, signed_in=signed_in, silent=silent_after):
                    self.sink.events.clear()
                    self.assertEqual(self.timed(kind, signed_in, silent_after), expected)


if __name__ == "__main__":
    # pump() only iterates the reactor; name lookups need its threads started.
    reactor.startRunning(False)
    try:
        result = unittest.main(exit=False).result
    finally:
        reactor.fireSystemEvent("shutdown")
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(not result.wasSuccessful())
