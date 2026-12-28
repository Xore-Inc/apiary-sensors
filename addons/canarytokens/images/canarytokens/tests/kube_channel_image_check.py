#!/usr/bin/env python3
"""Run inside the image build: the kubeconfig channel over real sockets.

A client certificate of the channel's CA is one hit per connection, whatever is sent after
the handshake, with the address from the PROXY header. Redis and the switchboard are stand-ins.
"""

import os
import socket
import ssl
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

os.environ.update(APIARY_CANARY_KUBE_HOST="kube.build.invalid", APIARY_CANARY_KUBE_PORT="6443")

from canarytokens import channel_input_mtls as channel  # noqa: E402
from canarytokens import kubeconfig, queries  # noqa: E402
from twisted.internet import reactor  # noqa: E402
from twisted.logger import LogLevel, globalLogPublisher  # noqa: E402

CLIENT = "192.0.2.77"
REQUEST = (
    b"GET /api/v1/pods?limit=500 HTTP/1.1\r\nHost: kube.build.invalid:6443\r\n"
    b"User-Agent: kubectl/v1.34.0 (linux/amd64)\r\nAccept: application/json\r\n\r\n"
)
STORE: dict = {}
HITS: list = []
FAULTS: list = []


def stored(key: str) -> dict:
    if key not in STORE:
        raise LookupError(key)
    return STORE[key]


def free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


def observe(event: dict) -> None:
    if "log_failure" in event or event["log_level"] >= LogLevel.error:
        FAULTS.append(event)


class Channel(unittest.TestCase):
    port = 0
    folder = Path()

    def setUp(self) -> None:
        HITS.clear()
        FAULTS.clear()

    def plain(self, address: str) -> socket.socket:
        plain = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        family = "TCP6 {} 2001:db8::1" if ":" in address else "TCP4 {} 192.0.2.1"
        plain.sendall(f"PROXY {family.format(address)} 41000 6443\r\n".encode())
        return plain

    def connect(self, certificate: str = "client") -> ssl.SSLSocket:
        context = ssl.create_default_context(cafile=str(self.folder / "server-ca.pem"))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if certificate:
            context.load_cert_chain(self.folder / f"{certificate}.pem")
        return context.wrap_socket(self.plain(CLIENT), server_hostname="kube.build.invalid")

    def send(self, data: bytes) -> bytes:
        with self.connect() as s:
            s.sendall(data)
            answer = b""
            try:
                while part := s.recv(4096):
                    answer += part
            except OSError:
                pass
        return answer

    def one_hit(self, wait: float = 2) -> SimpleNamespace:
        until = time.monotonic() + wait
        while not HITS and time.monotonic() < until:
            time.sleep(0.02)
        time.sleep(0.2)  # a second one would be here by then
        self.assertEqual(len(HITS), 1)
        self.assertEqual(FAULTS, [])
        self.assertEqual(HITS[0].src_ip, CLIENT)
        return HITS[0]

    def test_a_request(self) -> None:
        self.assertTrue(self.send(REQUEST).startswith(b"HTTP/1.1 401 Unauthorized\r\n"))
        hit = self.one_hit()
        self.assertEqual(hit.useragent, "kubectl/v1.34.0 (linux/amd64)")
        self.assertEqual(hit.location, "/api/v1/pods")

    def test_the_handshake_alone(self) -> None:
        self.connect().close()
        self.assertEqual(self.one_hit().location, "")

    def test_a_silent_connection(self) -> None:
        with mock.patch.object(channel, "HIT_WAIT", 0.3), self.connect():
            self.one_hit()
        time.sleep(0.2)
        self.assertEqual(len(HITS), 1)

    def test_what_is_no_request(self) -> None:
        for data in (
            b"GARBAGE\r\n\r\n",
            b"\r\n",
            b"GET / HTTP/1.1\r\nHost: x\r\nNoColon\r\n\r\n",
        ):
            with self.subTest(data):
                self.setUp()
                self.assertTrue(self.send(data).startswith(b"HTTP/1.1 400 Bad Request\r\n"))
                self.one_hit()

    def test_other_ends(self) -> None:
        agent = b"GET /\xff HTTP/1.1\r\nHost: x\r\nUser-Agent: \xff" + b"a" * 9000 + b"\r\n\r\n"
        for data in (b"A" * 100_000 + b"\r\n\r\n", agent):
            with self.subTest(data[:9]):
                self.setUp()
                self.send(data)
                self.assertLessEqual(len(self.one_hit().useragent), 2048)

    def test_control_characters(self) -> None:
        self.send(b"GET /\x1b[31m\x07 HTTP/1.1\r\nHost: x\r\nUser-Agent: a\x00\x1b]0;b\x9b\r\n\r\n")
        hit = self.one_hit()
        self.assertTrue((hit.useragent + hit.location).isprintable())
        self.assertEqual(hit.location, "/.[31m.")

    def test_one_address_has_a_share_of_the_places(self) -> None:
        def ended(s: socket.socket) -> bool:
            s.settimeout(0.05)
            try:
                return s.recv(1) == b""
            except TimeoutError:
                return False
            except OSError:
                return True

        for addresses in ([CLIENT] * 40, [f"2001:db8:7::{n:x}" for n in range(1, 41)]):
            with self.subTest(addresses[1]):
                self.setUp()
                held = [self.plain(address) for address in addresses]  # each stays silent
                time.sleep(1.5)
                self.assertEqual(sum(not ended(s) for s in held), channel.PER_SOURCE)
                other = self.plain("203.0.113.5")
                time.sleep(1.2)
                self.assertFalse(ended(other))
                for s in (*held, other):
                    s.close()
                time.sleep(0.2)
        self.send(REQUEST)  # the places are free again
        self.one_hit()

    def test_what_counts_as_one_address(self) -> None:
        for host, source in (
            ("192.0.2.7", "192.0.2.7"),
            ("::ffff:192.0.2.7", "192.0.2.7"),
            ("2001:db8::7", "2001:db8::/64"),
            ("not an address", "not an address"),
        ):
            self.assertEqual(channel.apiary_source(host), source)

    def test_no_connection_lasts(self) -> None:
        with mock.patch.object(channel, "LONGEST", 0.6), self.plain(CLIENT) as s:
            started = time.monotonic()
            with self.assertRaises(OSError):
                while time.monotonic() - started < 5:
                    s.sendall(b"\x16")
                    time.sleep(0.05)
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(HITS, [])

    def test_no_certificate_of_this_ca(self) -> None:
        for certificate in ("", "foreign"):
            with self.subTest(certificate), self.assertRaises(OSError):
                with self.connect(certificate) as s:
                    s.sendall(REQUEST)
                    if not s.recv(100):
                        raise ConnectionError
        time.sleep(0.3)
        self.assertEqual(HITS, [])


def pem(name: str, certificate: dict) -> None:
    (Channel.folder / f"{name}.pem").write_bytes(certificate["c"] + certificate["k"])


def run(result: list) -> None:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Channel)
    try:
        result.append(unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
    finally:
        reactor.callFromThread(reactor.stop)


def main() -> int:
    result: list = []
    drop = SimpleNamespace(
        add_canarydrop_hit=lambda token_hit: HITS.append(token_hit),
        canarytoken=SimpleNamespace(value=lambda: "token"),
    )
    with (
        tempfile.TemporaryDirectory() as folder,
        mock.patch.object(channel, "get_certificate", stored),
        mock.patch.object(channel, "save_certificate", STORE.__setitem__),
        mock.patch.object(channel, "save_kc_endpoint"),
        mock.patch.object(channel, "get_canarydrop", lambda canarytoken: drop),
        mock.patch.object(channel, "is_tor_relay", lambda ip: False),
        mock.patch.object(queries, "get_geoinfo", lambda ip: None),
    ):
        Channel.folder, Channel.port = Path(folder), free_port()
        service = channel.ChannelKubeConfig(
            SimpleNamespace(PUBLIC_IP="192.0.2.1", DOMAINS=["build.invalid"]),
            SimpleNamespace(CHANNEL_MTLS_KUBECONFIG_PORT=Channel.port, SWITCHBOARD_SCHEME="http"),
            mock.MagicMock(),
        ).service
        pem("server-ca", STORE[kubeconfig.ServerCA])
        pem("client", channel.mTLS.generate_new_certificate(kubeconfig.ClientCA, "client"))
        pem("foreign", channel.mTLS.generate_new_ca("client"))
        globalLogPublisher.addObserver(observe)
        service.startService()
        reactor.callWhenRunning(threading.Thread(target=run, args=(result,)).start)
        reactor.run()
    return 0 if result == [True] else 1


if __name__ == "__main__":
    raise SystemExit(main())
