#!/usr/bin/env python3
"""Test dionaea/mqtt_patch.py (#4485).

Applies the patch to a stand-in handler and checks every acknowledgment with a
strict parser: the remaining length equals the bytes that follow, and the
packet identifier and return codes belong to the request.

Usage: dionaea/tests/test_mqtt_patch.py
"""

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

MODULE_PATH = Path(__file__).resolve().parent.parent / "mqtt_patch.py"
SPEC = importlib.util.spec_from_file_location("mqtt_patch", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

# mqtt.py is indented with tabs.
STAND_IN = (
    "class Handler:\n"
    "\tdef __init__(self):\n"
    "\t\tself.sent, self.closed, self.passed = [], False, []\n"
    "\tdef send(self, data):\n"
    "\t\tself.sent.append(data)\n"
    "\tdef close(self):\n"
    "\t\tself.closed = True\n"
    + MODULE.OLD_ENTRY
    + "\t\tself.passed.append(data)\n"
    # A stand-in for the upstream CONNECT: parse, record, answer.
    + "\t\tif data:\n"
    + "\t\t\tif b'broken' in data:\n"
    + "\t\t\t\treturn 0\n"
    + "\t\t\tif data:\n"
    + "\t\t\t\tx = Fields(data)\n"
    + MODULE.OLD_CONNECT
    + "\t\t\t\tself.send(bytes([0x20, 2, 0, 0]))\n"
    + "\t\treturn len(data)\n"
)


class Incident:
    seen: list = []

    def __init__(self, name):
        self.name = name

    def report(self):
        Incident.seen.append(self)


class Fields:
    def __init__(self, data):
        self.ClientID, self.WillTopic, self.WillMessage = data, b"", b""
        self.Username, self.Password = b"", b""


class Logger:
    def warning(self, *args):
        pass


def handler():
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "mqtt.py"
        target.write_text(STAND_IN)
        MODULE.apply_patch(target)
        assert "already patched" in MODULE.apply_patch(target)
        source = target.read_text()
    Incident.seen = []
    scope = {"incident": Incident, "logger": Logger(), "Fields": Fields}
    exec(compile(source, "mqtt.py", "exec"), scope)  # noqa: S102
    return scope["Handler"]()


def remaining(n):
    out = bytearray()
    while True:
        n, digit = divmod(n, 128)
        out.append(digit | (0x80 if n else 0))
        if not n:
            return bytes(out)


def packet(head, body):
    return bytes([head]) + remaining(len(body)) + body


def string(value):
    return len(value).to_bytes(2, "big") + value


def strict(reply):
    size, pos = 0, 1
    for shift in (0, 7, 14, 21):
        size |= (reply[pos] & 0x7F) << shift
        pos += 1
        if not reply[pos - 1] & 0x80:
            break
    assert len(reply) - pos == size, reply.hex()
    return reply[0], reply[pos:]


def subscribe(mid, *filters):
    body = mid.to_bytes(2, "big")
    for topic, qos in filters:
        body += string(topic) + bytes([qos])
    return packet(0x82, body)


CONNECT = packet(0x10, string(b"MQTT") + b"\x04\x02\x00\x1e" + string(b"c"))
PING = packet(0xC0, b"")


def connected():
    h = handler()
    h.handle_io_in(CONNECT)
    h.passed.clear()
    h.sent.clear()
    Incident.seen = []
    return h


class MqttPatchTest(unittest.TestCase):
    def replies(self, data):
        h = connected()
        self.assertEqual(h.handle_io_in(data), len(data))
        self.assertFalse(h.closed)
        return [strict(r) for r in h.sent]

    def refused(self, data, h=None):
        h = h or connected()
        self.assertEqual(h.handle_io_in(data), len(data))
        self.assertEqual((h.sent, h.closed), ([], True))
        return h

    def test_suback_has_one_code_per_filter(self):
        data = subscribe(7, (b"#", 2), (b"$SYS/#", 0), (b"+/a/#", 1))
        self.assertEqual(self.replies(data), [(0x90, b"\x00\x07\x02\x00\x01")])
        self.assertEqual(Incident.seen[0].subscribetopic, b"#")
        self.assertEqual(Incident.seen[0].subscribemessageid, 7)

    def test_long_requests_keep_their_identifier(self):
        filters = [(b"t/%03d" % n, 0) for n in range(130)]
        [(head, body)] = self.replies(subscribe(513, *filters))
        self.assertEqual((head, body), (0x90, b"\x02\x01" + bytes(130)))
        data = packet(0x32, string(b"long/topic") + b"\x00\x09" + b"x" * 300)
        self.assertEqual(self.replies(data), [(0x40, b"\x00\x09")])
        self.assertEqual(Incident.seen[0].publishmessage, b"x" * 300)

    def test_a_long_message_is_cut_and_marked(self):
        for size, kept in ((8192, b"x" * 8192), (9000, b"x" * 8192 + b" [cut]")):
            self.replies(packet(0x30, string(b"a") + b"x" * size))
            self.assertEqual(Incident.seen[0].publishmessage, kept)

    def test_unsubscribe_gets_unsuback_and_its_own_record(self):
        data = packet(0xA2, b"\x00\x05" + string(b"#") + string(b"a/b"))
        self.assertEqual(self.replies(data), [(0xB0, b"\x00\x05")])
        [record] = Incident.seen
        self.assertEqual(record.name, "dionaea.modules.python.mqtt.unsubscribe")
        self.assertEqual((record.unsubscribemessageid, record.unsubscribetopic), (5, b"#"))
        self.assertFalse(hasattr(record, "subscribetopic"))

    def test_records_stop_at_the_limit_and_replies_go_on(self):
        data = subscribe(1, (b"a", 0)) * 300 + packet(0x30, string(b"a") + b"m") * 300
        self.assertEqual(len(self.replies(data)), 300)
        self.assertEqual(len(Incident.seen), 256)  # CONNECT was the first record.
        self.assertEqual(Incident.seen[-1].limit, "records")

    def test_many_packets_keep_the_connection(self):
        h = connected()
        h.handle_io_in(PING * 15000)
        for _ in range(100):
            h.handle_io_in(PING)
        self.assertEqual((len(h.sent), h.closed, Incident.seen), (15100, False, []))

    @mock.patch("time.monotonic", return_value=1000.0)
    def test_the_record_budget_is_shared_and_keeps_a_reserve(self, clock):
        first = connected()
        big = packet(0x32, string(b"a") + b"\x00\x03" + b"x" * 8000)
        for _ in range(8):
            h = type(first)()
            h._connected = True
            h.handle_io_in(big * 200)
            self.assertEqual((len(h.sent), h.closed), (200, False))
        limits = [i.limit for i in Incident.seen if i.name.endswith(".limit")]
        self.assertEqual(limits, ["budget"])
        spent = len(CONNECT) + 256
        full = [i for i in Incident.seen if len(getattr(i, "publishmessage", b"")) == 8000]
        self.assertEqual(len(full), (8388608 - spent) // (8000 + 1 + 256))

        Incident.seen = []
        late = type(first)()
        late.handle_io_in(packet(0x10, b"y" * 9000) + big * 3)
        self.assertEqual([i.name.rsplit(".", 1)[1] for i in Incident.seen], ["connect", "publish"])
        self.assertEqual(len(Incident.seen[0].clientid), 256 + len(b" [cut]"))
        self.assertEqual(Incident.seen[1].publishmessage, b"x" * 256 + b" [cut]")

        clock.return_value = 1060.0
        Incident.seen = []
        late.handle_io_in(big)
        self.assertEqual(len(Incident.seen[0].publishmessage), 8000)

    @mock.patch("time.monotonic", return_value=1000.0)
    def test_replies_are_the_same_with_a_full_and_a_spent_budget(self, clock):
        inputs = [
            CONNECT + subscribe(1, (b"#", 0)) + PING,
            CONNECT + packet(0x32, string(b"a") + b"\x00\x03m"),
            CONNECT + CONNECT,
            packet(0x10, b"broken"),
            packet(0x10, b""),
            packet(0x30, string(b"a") + b"m"),
            subscribe(1, (b"a#", 0)),
        ]

        def outcome(data, left):
            h = handler()
            type(h)._window, type(h)._told = 1000.0, False
            type(h)._left = {"main": left, "reserve": left}
            used = h.handle_io_in(data)
            records = [i for i in Incident.seen if not i.name.endswith(".limit")]
            return (used, h.sent, h.closed, h.passed), records

        for data in inputs:
            with self.subTest(data=data):
                full, recorded = outcome(data, 8388608)
                spent, silent = outcome(data, 0)
                self.assertEqual(full, spent)
                self.assertEqual(silent, [])
        self.assertTrue(outcome(inputs[0], 8388608)[1])

    def test_pingreq_is_answered_without_the_upstream_code(self):
        h = connected()
        h.handle_io_in(PING)
        self.assertEqual((h.sent, h.passed), ([b"\xd0\x00"], []))

    def test_publish_by_quality_of_service(self):
        self.assertEqual(self.replies(packet(0x30, string(b"a") + b"m")), [])
        self.assertEqual(self.replies(packet(0x31, string(b"a") + b"m")), [])
        for head, reply in ((0x32, 0x40), (0x34, 0x50), (0x3B, 0x40)):
            data = packet(head, string(b"a") + b"\x00\x03m")
            self.assertEqual(self.replies(data), [(reply, b"\x00\x03")])

    def test_release_and_stray_acknowledgments(self):
        for head, reply in ((0x50, 0x62), (0x62, 0x70)):
            self.assertEqual(self.replies(packet(head, b"\x00\x09")), [(reply, b"\x00\x09")])
        for head in (0x40, 0x70):
            self.assertEqual(self.replies(packet(head, b"\x00\x09")), [])

    def test_every_packet_of_a_segment_is_handled(self):
        h = connected()
        h.handle_io_in(subscribe(1, (b"a", 0)) + PING)
        self.assertEqual((len(h.sent), h.passed), (2, []))
        data = packet(0x34, string(b"a") + b"\x00\x02m") + packet(0x62, b"\x00\x02")
        self.assertEqual([r[0] for r in self.replies(data)], [0x50, 0x70])
        h = handler()
        h.handle_io_in(CONNECT + subscribe(1, (b"a", 0)))
        self.assertEqual((h.passed, len(h.sent)), ([CONNECT], 2))

    def test_a_partial_request_waits(self):
        data = subscribe(1, (b"abc", 0))
        for end, used in ((1, 0), (len(data) - 2, 0)):
            h = connected()
            self.assertEqual(h.handle_io_in(data[:end]), used)
            self.assertEqual((h.sent, h.closed), ([], False))
        h = connected()
        self.assertEqual(h.handle_io_in(PING + data[:-1]), len(PING))

    def test_refused_packets_close_the_connection(self):
        heads = (0x83, 0x86, 0x92, 0xA3, 0xC2, 0x00, 0xF0, 0x20, 0x90, 0xB0, 0xD0)
        heads += (0x80, 0xA0, 0x60, 0x11, 0xE1, 0x41, 0x61, 0x71)
        bad = [bytes([head, 2, 0, 1]) for head in heads]
        bad += [
            subscribe(1),
            subscribe(0, (b"a", 0)),
            subscribe(1, (b"a", 3)),
            packet(0x82, b"\x00\x01\x00\x09a"),
            packet(0xA2, b"\x00\x00" + string(b"a")),
            packet(0x32, string(b"a") + b"\x00\x00m"),
            packet(0x36, string(b"a") + b"\x00\x01"),
            packet(0x62, b"\x00\x00"),
            packet(0x62, b"\x00\x01x"),
            packet(0xC0, b"x"),
            b"\x30\xff\xff\xff\xff\x01",
            CONNECT,
        ]
        for topic in (b"", b"a#", b"a+", b"#/a", b"\xff\xfe", b"a\x00b"):
            bad.append(subscribe(1, (topic, 0)))
        for topic in (b"", b"a/#", b"+"):
            bad.append(packet(0x32, string(topic) + b"\x00\x03m"))
        for data in bad:
            with self.subTest(data=data.hex()):
                self.refused(data)

    def test_before_connect_nothing_is_answered(self):
        for data in (PING, subscribe(1, (b"a", 0)), packet(0x30, string(b"a") + b"m")):
            with self.subTest(data=data.hex()):
                self.refused(data, handler())
        self.assertEqual(Incident.seen[0].publishtopic, b"a")

    def test_disconnect_closes(self):
        h = self.refused(packet(0xE0, b"") + PING)
        self.assertEqual(h.passed, [])

    def test_an_unknown_source_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "mqtt.py"
            target.write_text("something else")
            with self.assertRaises(SystemExit):
                MODULE.apply_patch(target)


if __name__ == "__main__":
    unittest.main()
