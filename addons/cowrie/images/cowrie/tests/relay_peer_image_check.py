#!/usr/bin/env python3
"""Run inside the image build: who may use the port that believes a PROXY header."""

import os
import socket
import sys

from cowrie.core.utils import create_endpoint_services
from twisted.application import service
from twisted.internet import protocol, reactor, threads

PLAIN, RELAY, UNSET = 21222, 21224, 21226
HEADER = b"PROXY TCP4 192.0.2.7 192.0.2.1 4000 22\r\n"


class Say(protocol.Protocol):
    def dataReceived(self, data: bytes) -> None:
        self.transport.write(self.transport.getPeer().host.encode())
        self.transport.loseConnection()


def ask(port: int, source: str) -> bytes:
    with socket.create_connection(("127.0.0.1", port), 5, (source, 0)) as s:
        try:
            s.sendall(HEADER + b"x" if port == RELAY else b"x")
            return s.recv(100)
        except ConnectionError:
            return b""


def check() -> list[str]:
    wrong = []
    for peer, port, source, want in (
        ("", PLAIN, "127.0.0.1", b"127.0.0.1"),
        ("", RELAY, "127.0.0.1", b""),
        ("127.0.0.2", RELAY, "127.0.0.2", b"192.0.2.7"),
        ("127.0.0.2", RELAY, "127.0.0.1", b""),
        ("127.0.0.2", RELAY, "127.0.0.22", b""),
        ("127.0.0.2", PLAIN, "127.0.0.1", b"127.0.0.1"),
    ):
        os.environ["RELAY_PEER"] = peer
        got = ask(port, source)
        if got != want:
            wrong.append(f"RELAY_PEER={peer!r} port {port} from {source}: {got!r}, not {want!r}")
    try:
        socket.create_connection(("127.0.0.1", UNSET), 5).close()
        wrong.append("without RELAY_PEER the relay port was opened")
    except ConnectionRefusedError:
        pass
    return wrong


wrong = ["not run"]


def done(result) -> None:
    global wrong
    wrong = result if isinstance(result, list) else [str(result)]
    reactor.stop()


top = service.MultiService()
say = protocol.Factory.forProtocol(Say)
os.environ.pop("RELAY_PEER", None)
unset = [f"haproxy:tcp:{UNSET}:interface=127.0.0.1", f"tcp:{PLAIN}:interface=127.0.0.1"]
create_endpoint_services(reactor, top, unset, say)
os.environ["RELAY_PEER"] = "127.0.0.2"
create_endpoint_services(reactor, top, [f"haproxy:tcp:{RELAY}:interface=127.0.0.1"], say)
top.startService()
reactor.callLater(0.2, lambda: threads.deferToThread(check).addBoth(done))
reactor.run()
sys.exit("\n".join(wrong) or 0)
