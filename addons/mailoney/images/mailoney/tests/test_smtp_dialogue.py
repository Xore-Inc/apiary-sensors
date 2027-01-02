#!/usr/bin/env python3
"""The mail decoy's replies: well formed, logins captured, one answer per login.

Usage: mailoney/tests/test_smtp_dialogue.py
"""

import base64
import hashlib
import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SOURCE = Path(__file__).resolve().parent.parent / "smtp_dialogue.py"
spec = importlib.util.spec_from_file_location("smtp_dialogue", SOURCE)
dialogue = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dialogue)


def b64(text):
    return base64.b64encode(text.encode()).decode()


class Client:
    """Answers the server's prompts in order and keeps them."""

    def __init__(self, *lines):
        self.lines, self.prompts = list(lines), []

    def __call__(self, prompt):
        self.prompts.append(prompt)
        return self.lines.pop(0) if self.lines else ""


class Replies(unittest.TestCase):
    def test_every_line_ends_in_crlf(self):
        reply = dialogue.wire(dialogue.hello("mx.example", "EHLO a"))
        self.assertEqual(reply.count(b"\n"), reply.count(b"\r\n"))
        self.assertTrue(reply.endswith(b"\r\n"))
        self.assertEqual(dialogue.wire("250 Ok\r\n"), b"250 Ok\r\n")

    def test_only_the_last_ehlo_line_has_no_hyphen(self):
        lines = dialogue.hello("mx.example", "ehlo a").splitlines()
        self.assertEqual(lines[0], "250-mx.example")
        self.assertTrue(all(line.startswith("250-") for line in lines[:-1]))
        self.assertTrue(lines[-1].startswith("250 "))

    def test_helo_gets_one_line(self):
        self.assertEqual(dialogue.hello("mx.example", "HELO a"), "250 mx.example\n")

    def test_nothing_is_offered_that_is_not_there(self):
        self.assertNotIn("STARTTLS", dialogue.hello("mx.example", "ehlo a"))

    def test_plain_commands(self):
        self.assertEqual(dialogue.simple("NOOP"), "250 2.0.0 Ok\n")
        self.assertEqual(dialogue.simple("rset"), "250 2.0.0 Ok\n")
        self.assertEqual(dialogue.simple("VRFY root"), "252 2.0.0 root\n")
        self.assertTrue(dialogue.simple("VRFY").startswith("501 "))
        self.assertIsNone(dialogue.simple("HELP"))


class Socket:
    """A client that sends these packets and closes."""

    def __init__(self, *packets):
        self.packets = list(packets)
        self.sendall = self.close = self.settimeout = None

    def recv(self, size):
        packet = self.packets.pop(0) if self.packets else b""
        if len(packet) > size:
            self.packets.insert(0, packet[size:])
        return packet[:size]


class ReadingLines(unittest.TestCase):
    def test_several_commands_in_one_packet_and_one_in_several(self):
        lines = dialogue.Lines(Socket(b"MAIL FROM:<a>\r\nRCPT TO:<b>\r\nDA", b"TA\r\n", b"rest"))
        read = [lines.line() for _ in range(5)]
        self.assertEqual(
            read, [b"MAIL FROM:<a>\r\n", b"RCPT TO:<b>\r\n", b"DATA\r\n", b"rest", b""]
        )

    def test_a_line_without_an_end_is_cut(self):
        lines = dialogue.Lines(Socket(b"x" * 5000))
        self.assertEqual([len(lines.line()) for _ in range(3)], [dialogue.MAX_LINE, 904, 0])

    def test_what_follows_a_message_is_the_next_command(self):
        message = b"Subject: x\r\n\r\n..\r\nhello\r\n.\r\n"
        whole = b"DATA\r\n" + message + b"QUIT\r\n"
        for size in range(1, len(whole) + 1):
            packets = [whole[at : at + size] for at in range(0, len(whole), size)]
            lines = dialogue.Lines(Socket(*packets))
            self.assertEqual(lines.line(), b"DATA\r\n")
            body = b""
            while not body.endswith(b"\r\n.\r\n"):
                body += lines.recv(4096)
            self.assertEqual((body, lines.line()), (message, b"QUIT\r\n"), size)

    def test_an_empty_message(self):
        lines = dialogue.Lines(Socket(b"DATA\r\n.\r\nQUIT\r\n"))
        self.assertEqual(
            [lines.line(), lines.recv(4096), lines.line()], [b"DATA\r\n", b".\r\n", b"QUIT\r\n"]
        )


class OrderOfCommands(unittest.TestCase):
    def codes(self, *requests):
        talk = dialogue.Conversation()
        return [(talk.refuse(request) or "ok").split()[0] for request in requests]

    def test_a_complete_mail_and_a_second_one(self):
        mail = ("MAIL FROM:<a>", "RCPT TO:<b>", "rcpt to:<c>", "DATA")
        self.assertEqual(self.codes("EHLO x", *mail, *mail, "QUIT"), ["ok"] * 10)

    def test_commands_out_of_order(self):
        requests = ("RCPT TO:<a>", "DATA", "MAIL FROM:<a>", "MAIL FROM:<a>", "DATA", "AUTH PLAIN", "RSET", "RCPT TO:<a>")  # fmt: skip
        self.assertEqual(self.codes(*requests), ["503", "503", "ok", "503", "554", "503", "ok", "503"])  # fmt: skip

    def test_incomplete_commands(self):
        self.assertEqual(
            self.codes("", "EHLO", "HELO ", "MAIL", "AUTH", "STARTTLS", "GET / HTTP/1.1"),
            ["500", "501", "501", "501", "501", "502", "221"],
        )

    def test_a_second_login_after_success(self):
        talk = dialogue.Conversation()
        self.assertIsNone(talk.refuse("AUTH LOGIN"))
        talk.authenticated = True
        self.assertIn("already authenticated", talk.refuse("AUTH LOGIN"))


class Logins(unittest.TestCase):
    def login(self, request, *lines, accept=lambda *_: False):
        client = Client(*lines)
        return dialogue.authenticate(request, client, accept), client.prompts

    def test_plain_with_and_without_an_initial_response(self):
        token = b64("\0User@example.org\0Secret1")
        for request, lines in ((f"AUTH PLAIN {token}", ()), ("AUTH PLAIN", (token + "\r\n",))):
            (username, password, sent, reply), _ = self.login(request, *lines)
            self.assertEqual((username, password, sent), ("User@example.org", "Secret1", token))
            self.assertEqual(reply, dialogue.REFUSED)

    def test_missing_padding_is_tolerated(self):
        token = b64("\0user@example.org\0pw").rstrip("=")
        self.assertEqual(self.login(f"AUTH PLAIN {token}")[0][:2], ("user@example.org", "pw"))

    def test_login_with_and_without_an_initial_response(self):
        user, secret = b64("User"), b64("Secret1")
        for request, lines in (
            ("AUTH LOGIN", (user + "\r\n", secret + "\r\n")),
            (f"AUTH LOGIN {user}", (secret + "\r\n",)),
        ):
            (username, password, _, _), prompts = self.login(request, *lines)
            self.assertEqual((username, password), ("User", "Secret1"))
            self.assertEqual(base64.b64decode(prompts[-1].split()[1]), b"Password:")

    def test_an_accepted_login_says_so(self):
        (*_, reply), _ = self.login(
            f"AUTH PLAIN {b64(chr(0) + 'a' + chr(0) + 'b')}", accept=lambda *_: True
        )
        self.assertEqual(reply, dialogue.ACCEPTED)

    def test_cancelled_broken_and_unknown_attempts(self):
        self.assertEqual(self.login("AUTH LOGIN", "*\r\n")[0][3], dialogue.CANCELLED)
        self.assertEqual(self.login("AUTH PLAIN *")[0][3], dialogue.CANCELLED)
        self.assertEqual(self.login("AUTH PLAIN !!!")[0][:2], ("", ""))
        self.assertEqual(self.login("AUTH GSSAPI")[0][3], dialogue.UNKNOWN_MECHANISM)


class AccountDecision(unittest.TestCase):
    PAIRS = [(f"user{n}", f"password{m}") for n in range(10) for m in range(30)]

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "key"

    def test_the_same_login_gets_the_same_answer_after_a_restart(self):
        before = dialogue.Accounts(self.path, 8)
        after = dialogue.Accounts(self.path, 8)
        self.assertEqual(
            [before.accept(*p) for p in self.PAIRS], [after.accept(*p) for p in self.PAIRS]
        )
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_some_logins_work_and_most_do_not(self):
        accepted = sum(dialogue.Accounts(self.path, 8).accept(*p) for p in self.PAIRS)
        self.assertGreater(accepted, len(self.PAIRS) / 16)
        self.assertLess(accepted, len(self.PAIRS) / 4)

    def test_another_installation_accepts_other_logins(self):
        here = dialogue.Accounts(self.path, 8)
        there = dialogue.Accounts(self.path.with_name("other"), 8)
        self.assertNotEqual(
            [here.accept(*p) for p in self.PAIRS], [there.accept(*p) for p in self.PAIRS]
        )

    def test_empty_logins_and_a_share_of_zero_are_refused(self):
        self.assertFalse(dialogue.Accounts(self.path, 1).accept("", ""))
        self.assertTrue(dialogue.Accounts(self.path, 1).accept("a", "b"))
        self.assertFalse(dialogue.Accounts(self.path, 0).accept("a", "b"))


class KeyFile(unittest.TestCase):
    """The key is made once and never replaced. Without a usable one every login is refused.

    The checks compare decisions and digests, so that no key is printed when one fails.
    """

    PAIRS = [(f"user{n}", "password") for n in range(64)]
    KEY = bytes(range(32))
    ACCEPTED_WITH_KEY = [6, 28, 50]  # one in 8, decided before this change

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        self.path = self.folder / "key"

    def decisions(self, accounts):
        return [n for n, pair in enumerate(self.PAIRS) if accounts.accept(*pair)]

    def state(self):
        status = self.path.stat()
        digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        return status.st_ino, status.st_mode, status.st_mtime_ns, digest

    def files(self):
        return sorted(entry.name for entry in self.folder.iterdir())

    def test_an_existing_key_decides_as_before(self):
        self.path.write_bytes(self.KEY)
        before = self.state()
        self.assertEqual(self.decisions(dialogue.Accounts(self.path, 8)), self.ACCEPTED_WITH_KEY)
        self.assertEqual(self.state(), before)

    def test_a_new_key_is_private_and_leaves_nothing_beside_it(self):
        dialogue.Accounts(self.path, 8)
        self.assertEqual(self.files(), ["key"])
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_a_read_error_refuses_and_the_same_key_counts_again_afterwards(self):
        self.path.write_bytes(self.KEY)
        before = self.state()
        failing = mock.patch.object(Path, "read_bytes", side_effect=PermissionError(13, "denied"))
        with self.assertLogs(dialogue.logger) as log:
            with failing:
                accounts = dialogue.Accounts(self.path, 8)
                self.assertEqual(self.decisions(accounts), [])
            self.assertEqual(self.decisions(accounts), self.ACCEPTED_WITH_KEY)
        self.assertEqual(self.state(), before)
        self.assertEqual(len(log.records), 2)  # the fault once, the recovery once

    def test_a_short_or_blank_file_is_left_alone_and_refuses(self):
        for content in (b"", self.KEY[:31], bytes(32)):
            with self.subTest(length=len(content)):
                self.path.write_bytes(content)
                before = self.state()
                with self.assertLogs(dialogue.logger, "ERROR") as log:
                    accounts = dialogue.Accounts(self.path, 1)
                    self.assertEqual(self.decisions(accounts), [])
                self.assertEqual(len(log.records), 1)
                self.assertEqual((self.state(), self.files()), (before, ["key"]))
                self.path.write_bytes(self.KEY)
                with self.assertLogs(dialogue.logger, "WARNING"):
                    self.assertEqual(len(self.decisions(accounts)), len(self.PAIRS))

    def test_a_refused_login_is_still_handed_on_to_be_recorded(self):
        self.path.write_bytes(b"short")
        with self.assertLogs(dialogue.logger, "ERROR"):
            accounts = dialogue.Accounts(self.path, 1)
        sent = b64("\0User\0Secret1")
        self.assertEqual(
            dialogue.authenticate(f"AUTH PLAIN {sent}", Client(), accounts.accept),
            ("User", "Secret1", sent, dialogue.REFUSED),
        )

    def test_a_missing_folder_refuses_until_a_key_can_be_made(self):
        path = self.folder / "later" / "key"
        with self.assertLogs(dialogue.logger, "ERROR"):
            accounts = dialogue.Accounts(path, 1)
            self.assertFalse(accounts.accept("a", "b"))
        path.parent.mkdir()
        with self.assertLogs(dialogue.logger, "WARNING"):
            self.assertTrue(accounts.accept("a", "b"))
        self.assertTrue(path.exists())

    def test_a_folder_that_takes_no_file_gives_no_key_of_its_own(self):
        failing = mock.patch.object(
            dialogue.tempfile, "mkstemp", side_effect=PermissionError(13, "denied")
        )
        with failing, self.assertLogs(dialogue.logger, "ERROR"):
            accounts = dialogue.Accounts(self.path, 1)
            self.assertFalse(accounts.accept("a", "b"))
        self.assertEqual(self.files(), [])

    def test_an_interrupted_start_leaves_no_file_behind(self):
        for broken in ("fsync", "link"):
            with self.subTest(broken):
                failing = mock.patch.object(dialogue.os, broken, side_effect=OSError(5, "broken"))
                with failing, self.assertLogs(dialogue.logger, "ERROR"):
                    accounts = dialogue.Accounts(self.path, 1)
                self.assertEqual(self.files(), [])
        with self.assertLogs(dialogue.logger, "WARNING"):
            self.assertTrue(accounts.accept("a", "b"))

    def test_the_loser_of_two_starts_takes_the_winners_key(self):
        real, other = os.link, []

        def second_start_first(source, target):
            if not other:
                other.append(None)
                other[0] = dialogue.Accounts(self.path, 8)
            real(source, target)

        with mock.patch.object(dialogue.os, "link", second_start_first):
            first = dialogue.Accounts(self.path, 8)
        self.assertEqual(self.decisions(first), self.decisions(other[0]))
        self.assertEqual(self.decisions(first), self.decisions(dialogue.Accounts(self.path, 8)))
        self.assertEqual(self.files(), ["key"])

    def test_starts_at_the_same_time_end_with_one_key(self):
        program = (
            "import importlib.util, pathlib, sys, time\n"
            "source, path, go = sys.argv[1:]\n"
            "spec = importlib.util.spec_from_file_location('smtp_dialogue', source)\n"
            "dialogue = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(dialogue)\n"
            "pathlib.Path(go + str(id(dialogue)) + str(time.monotonic_ns())).touch()\n"
            "while not pathlib.Path(go).exists():\n"
            "    time.sleep(0.001)\n"
            "accounts = dialogue.Accounts(path, 8)\n"
            "print([n for n in range(64) if accounts.accept(f'user{n}', 'password')])\n"
        )
        for turn in range(3):
            with self.subTest(turn):
                path, ready = self.folder / f"key{turn}", self.folder / f"ready{turn}"
                ready.mkdir()
                go = str(ready / "go")
                command = [sys.executable, "-B", "-c", program, str(SOURCE), str(path), go]
                starts = [subprocess.Popen(command, stdout=subprocess.PIPE) for _ in range(6)]
                until = time.monotonic() + 30
                while len(list(ready.iterdir())) < len(starts) and time.monotonic() < until:
                    time.sleep(0.01)
                Path(go).touch()
                answers = {start.communicate(timeout=30)[0] for start in starts}
                self.assertEqual([start.returncode for start in starts], [0] * len(starts))
                self.assertEqual(len(answers), 1)
                restarted = str(self.decisions(dialogue.Accounts(path, 8))).encode()
                self.assertEqual(answers.pop().strip(), restarted)

    def test_the_log_names_the_fault_and_no_key(self):
        content = self.KEY[:31]
        self.path.write_bytes(content)
        with self.assertLogs(dialogue.logger) as log:
            accounts = dialogue.Accounts(self.path, 1)
            accounts.accept("a", "b")
            self.path.write_bytes(self.KEY)
            accounts.accept("a", "b")
        text = "\n".join(log.output)
        for value in (content, self.KEY):
            for form in (value.hex(), repr(value)[2:-1], base64.b64encode(value).decode()[:40]):
                self.assertFalse(form in text, "a key is in the log")


class UnknownLines(unittest.TestCase):
    """#3489: lines that are no command are logged, with secrets in their own fields."""

    def setUp(self):
        self.conversation = dialogue.Conversation()

    def fields(self, line):
        return self.conversation.unknown(line)

    def test_a_plain_line_and_whether_a_message_came_first(self):
        self.assertEqual(
            self.fields("HELLO there"),
            {"command": "hello there", "after_message": False, "truncated": False},
        )
        for line in ("MAIL FROM:<a@b.example>", "RCPT TO:<c@d.example>", "DATA"):
            self.assertIsNone(self.conversation.refuse(line))
        self.conversation.refuse("RSET")
        self.assertTrue(self.fields("GET /x HTTP/1.1")["after_message"])

    def test_a_refused_data_is_no_message(self):
        self.assertIsNotNone(self.conversation.refuse("DATA"))
        self.assertFalse(self.fields("hello")["after_message"])

    def test_length_and_number_are_limited(self):
        long = self.fields("x" * 5000)
        self.assertEqual((len(long["command"]), long["truncated"]), (512, True))
        kept = [self.fields(f"line {n}") for n in range(40)]
        self.assertEqual(sum(f is not None for f in kept), dialogue.MAX_RECORDED_LINES - 1)

    def test_a_password_never_stays_in_the_line(self):
        cases = (
            ("PASS Secret 1", "pass", None, "Secret 1"),
            ("a1 LOGIN bob Secret", "a1 login", "bob", "Secret"),
            ("AUTHINFO PASS Secret", "authinfo pass", None, "Secret"),
            ("Authorization: Basic U2VjcmV0", "authorization:", None, "Basic U2VjcmV0"),
            (
                "a2 AUTHENTICATE PLAIN AGJvYgBTZWNyZXQ=",
                "a2 authenticate plain",
                None,
                "AGJvYgBTZWNyZXQ=",
            ),
            (
                "GET http://bob:Secret@host.test/ HTTP/1.1",
                "get http://host.test/ http/1.1",
                "bob",
                "Secret",
            ),
            (
                "POST /l?user=bob&Password=Secret HTTP/1.1",
                "post /l?user=bob&password= http/1.1",
                None,
                "Secret",
            ),
        )
        for line, command, username, password in cases:
            fields = dialogue.Conversation().unknown(line)
            self.assertEqual(fields["command"], command, line)
            self.assertEqual(fields.get("username"), username, line)
            self.assertEqual(fields.get("password"), password, line)

    def test_what_follows_a_refused_auth_is_a_secret(self):
        for line in ("MAIL FROM:<a@b.example>", "AUTH LOGIN"):
            self.conversation.refuse(line)
        fields = self.fields("U2VjcmV0")
        self.assertEqual((fields["command"], fields["password"]), ("", "U2VjcmV0"))

    def test_the_same_line_without_an_auth_is_kept_as_it_is(self):
        self.assertEqual(self.fields("U2VjcmV0")["command"], "u2vjcmv0")

    def test_a_user_name_is_no_secret(self):
        fields = self.fields("USER bob")
        self.assertEqual((fields["command"], fields["username"]), ("user bob", "bob"))


class Recorded(unittest.TestCase):
    """What a session leaves in the record (#3489). None of it changes a reply."""

    def test_an_envelope_says_whether_the_visitor_greeted(self):
        conversation = dialogue.Conversation()
        self.assertEqual(conversation.envelope("MAIL FROM:<a@example.org>")["greeting"], "")
        conversation.greet("EHLO Client.example.org")
        fields = conversation.envelope("RCPT TO:<b@example.org>")
        self.assertEqual(
            fields,
            {"command": "rcpt to:<b@example.org>", "greeting": "Client.example.org"},
        )

    def test_a_command_in_an_address_is_kept_as_sent(self):
        line = 'RCPT TO:<"$(echo QUJD)"@example.org>'
        fields = dialogue.Conversation().envelope(line)
        self.assertEqual(fields["command"], line.lower())
        self.assertEqual(fields["as_sent"], line)

    def test_a_host_name_in_the_greeting_is_no_event(self):
        conversation = dialogue.Conversation()
        for line in ("EHLO mail.example.org", "HELO [192.0.2.1]", "EHLO [IPv6:2001:db8::1]"):
            self.assertIsNone(conversation.greet(line))
        self.assertIsNone(conversation.greet("NOOP"))
        self.assertIsNone(conversation.greet("EHLO"))

    def test_any_other_greeting_is_an_event(self):
        conversation = dialogue.Conversation()
        fields = conversation.greet("EHLO $(Id)")
        self.assertEqual(fields["as_sent"], "EHLO $(Id)")
        self.assertEqual(fields["greeting"], "$(Id)")

    def test_the_record_of_one_session_is_bounded(self):
        conversation = dialogue.Conversation()
        line = "EHLO `" + "a" * 4000
        events = [conversation.greet(line) for _ in range(50)]
        self.assertEqual(sum(e is not None for e in events), dialogue.MAX_RECORDED_GREETINGS)
        self.assertEqual(len(conversation.greeting), dialogue.MAX_GREETING_CHARS)
        self.assertEqual(len(events[0]["as_sent"]), dialogue.MAX_RECORDED_CHARS)
        kept = [conversation.envelope("RCPT TO:<a@example.org>") for _ in range(1500)]
        self.assertEqual(sum(e is not None for e in kept), dialogue.MAX_RECORDED_ENVELOPES)


if __name__ == "__main__":
    unittest.main()
