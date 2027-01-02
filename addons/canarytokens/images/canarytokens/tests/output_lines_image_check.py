#!/usr/bin/env python3
"""Run inside the image build: nothing of a request reaches the token service's output.

The patched frontend and switchboard run against a throwaway Redis. Every field of every
create request and everything a visit brings is a planted value; so are the tokens, their
keys and the addresses. None of them may be in what the two processes write, while the
alerts still carry them.
"""

import base64
import http.client
import http.server
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import typing
import unittest
from pathlib import Path

os.environ.update(
    CANARY_PUBLIC_IP="127.0.0.1",
    CANARY_DOMAINS="tokens.example.com",
    CANARY_NXDOMAINS="tokens.example.com",
    CANARY_PUBLIC_DOMAIN="tokens.example.com",
    CANARY_WG_PRIVATE_KEY_SEED=base64.b64encode(os.urandom(32)).decode(),
    CANARY_REDIS_HOST="127.0.0.1",
    CANARY_SWITCHBOARD_HOSTNAME="127.0.0.1",
    CANARY_FORCE_HTTPS="true",
    CANARY_USING_NGINX="true",
    CANARY_CHANNEL_HTTP_PORT="8083",
    CANARY_REAL_IP_HEADER="cf-connecting-ip",
    APIARY_CANARY_KUBE_HOST="kube.tokens.example.com",
    APIARY_CANARY_KUBE_PORT="6443",
    PYTHONPATH="/srv",
    PYTHONUNBUFFERED="1",
    HOME="/tmp",
)

from canarytokens import models  # noqa: E402

API = "http://127.0.0.1:8082/d3aece8093b71007b5ccfedad91ebb11"
HOOK = "http://127.0.0.1:9000/"
PEER = "127.0.0.9"  # where every request comes from
VISITOR = "203.0.113.77"  # the address a visit claims
PLANTED: dict[str, str] = {PEER: "peer address", VISITOR: "visitor address"}
ALERTS: list[str] = []
OUTPUT: dict[str, str] = {}
HITS: dict[str, int] = {}
MISSING: list[str] = []
MADE: dict[str, dict] = {}


def plant(where: str) -> str:
    value = f"zzmk{len(PLANTED):04d}q"
    PLANTED[value] = where
    return value


class Hook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        ALERTS.append(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


def call(url: str, data: bytes | None = None, headers: dict | None = None) -> tuple[int, bytes]:
    address = url.split("/")[2]
    host, _, port = address.partition(":")
    connection = http.client.HTTPConnection(host, int(port), timeout=30, source_address=(PEER, 0))
    try:
        method = "GET" if data is None else "POST"
        connection.request(method, url.split(address, 1)[1], data, headers or {})
        answer = connection.getresponse()
        return answer.status, answer.read()
    finally:
        connection.close()


def generate(body: object) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json", "User-Agent": plant("create user agent")}
    status, out = call(API + "/generate", json.dumps(body).encode(), headers)
    try:
        return status, json.loads(out)
    except ValueError:
        return status, {}


def create_requests() -> None:
    # Every field of every request model, as a planted value.
    for request in typing.get_args(typing.get_args(models.AnyTokenRequest)[0]):
        kind = typing.get_args(request.model_fields["token_type"].annotation)[0].value
        name = request.__name__
        body = {field: plant(f"{name}.{field}") for field in request.model_fields}
        body.update(
            token_type=kind,
            email=plant(f"{name}.email") + "@example.com",
            webhook_url=HOOK + plant(f"{name}.webhook_url"),
        )
        generate(body)
    # Requests that succeed, so that every token can be visited.
    redirect = {"redirect_url": HOOK + plant("redirect url")}
    for kind, extra in {
        "web": {},
        "dns": {},
        "qr_code": {},
        "smtp": {},
        "my_sql": {},
        "log4shell": {},
        "wireguard": {},
        "kubeconfig": {},
        "ms_word": {},
        "adobe_pdf": {},
        "slow_redirect": redirect,
        "fast_redirect": redirect,
        "cmd": {"cmd_process": plant("process name") + ".exe"},
        "clonedsite": {"clonedsite": plant("cloned site") + ".example.com"},
    }.items():
        body = {
            "token_type": kind,
            "memo": plant(f"memo of {kind}"),
            "webhook_url": HOOK + plant(f"webhook of {kind}"),
            **extra,
        }
        # With an alert address the service tries e-mail first, which is not set up here.
        if kind not in ("web", "dns", "my_sql", "smtp"):
            body["email"] = plant(f"email of {kind}") + "@example.com"
        status, out = generate(body)
        if status != 200 or not out.get("token"):
            raise AssertionError(f"no {kind} token: {status}")
        MADE[kind] = out
        PLANTED[out["token"]] = f"token of {kind}"
        PLANTED[out["auth_token"]] = f"key of {kind}"
    # Bodies that are no request.
    memo, email = plant("form memo"), plant("form email")
    form = f"type=web&memo={memo}&email={email}@example.com".encode()
    call(API + "/generate", form, {"Content-Type": "application/x-www-form-urlencoded"})
    for broken in ('{"memo": "' + plant("broken json"), json.dumps([plant("json list")])):
        call(API + "/generate", broken.encode(), {"Content-Type": "application/json"})
    # The management pages and API carry token and key in the query.
    for out in MADE.values():
        pair = f"?token={out['token']}&auth={out['auth_token']}"
        for path in ("/manage", "/history"):
            call(API + path + pair)
            call("http://127.0.0.1:8082" + path + pair)
    call(API + f"/manage?token={MADE['web']['token']}&auth=" + plant("wrong key"))
    call("http://127.0.0.1:8082/nest/manage/" + plant("page path"))
    call("http://127.0.0.1:8082/" + plant("unknown path") + "?q=" + plant("unknown query"))
    upgrade = {
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(),
    }
    call(
        f"http://127.0.0.1:8082/{plant('upgrade path')}?q={plant('upgrade query')}", headers=upgrade
    )


def visit(url: str, what: str, data: bytes | None = None) -> None:
    headers = {
        "User-Agent": plant(f"user agent, {what}"),
        "Referer": f"http://{plant(f'referer, {what}')}.example/",
        "CF-Connecting-IP": VISITOR,
        "X-Forwarded-For": VISITOR,
        "Accept": "text/html",
        "Accept-Language": plant(f"language, {what}"),
        "Cookie": "a=" + plant(f"cookie, {what}"),
    }
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    call(url, data, headers)


def visits() -> None:
    for kind, out in MADE.items():
        if str(out.get("token_url", "")).startswith("http"):
            url = "http://127.0.0.1:8083/" + out["token_url"].split("/", 3)[3]
            visit(f"{url}?q={plant(f'query, {kind}')}", kind)
            post = f"key={plant('post key')}&{plant('post field')}={plant('post value')}"
            visit(url, f"{kind} post", post.encode())
    web = "http://127.0.0.1:8083/" + MADE["web"]["token_url"].split("/", 3)[3]
    visit(web, "bytes that are no text", f"n={plant('odd post')}&%ff%fe=%ff".encode())
    base = "http://127.0.0.1:8083/"
    visit(f"{base}{plant('path without a token')}?x={plant('its query')}", "no token")
    visit(base + plant("posted path"), "no token post", f"a={plant('its body')}".encode())
    visit(f"{base}{'a' * 25}?x={plant('unknown token query')}", "unknown token")
    report = f"a/cr?auth={plant('report key')}&canarytoken={plant('report token')}"
    visit(base + report, "report", b"")


def tcp(port: int, *parts: bytes) -> None:
    with socket.create_connection(("127.0.0.1", port), 30, source_address=(PEER, 0)) as s:
        s.settimeout(2)
        for part in (*parts, b""):
            try:
                s.recv(400)
            except OSError:
                pass
            try:
                s.sendall(part)
            except OSError:
                return


def mysql(user: bytes, rest: bytes) -> bytes:
    return struct.pack("!4s4sc27x25s", b"\x01" * 4, b"\x02" * 4, b"!", user) + rest


def mail(sender: str, recipient: str) -> None:
    link = f"http://{plant('mail link')}.example/"
    message = (
        f"Subject: {plant('mail subject')}\r\nX-A: {plant('mail header')}\r\n\r\n{link}\r\n.\r\n"
    )
    tcp(
        2500,
        f"EHLO {plant('mail greeting')}\r\n".encode(),
        f"MAIL FROM:<{sender}@example.com>\r\n".encode(),
        f"RCPT TO:<{recipient}>\r\n".encode(),
        b"DATA\r\n",
        message.encode(),
        b"QUIT\r\n",
    )


def dns(name: bytes) -> None:
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for label in name.split(b"."):
        query += bytes([len(label)]) + label
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((PEER, 0))
        s.settimeout(3)
        s.sendto(query + b"\x00\x00\x01\x00\x01", ("127.0.0.1", 5354))
        try:
            s.recv(512)
        except OSError:
            pass


def other_channels() -> None:
    token = MADE["my_sql"]["token"].encode()
    tcp(3306, mysql(token, b"en_US" + plant("mysql client host").encode() + b"\x00"))
    tcp(3306, mysql(plant("mysql user").encode(), plant("mysql rest").encode() * 2))
    tcp(3306, mysql(token, b"\xff\xfe" + plant("mysql bytes").encode() * 2))
    tcp(3306, mysql(b"a" * 25, plant("mysql unknown token").encode() * 2))
    tcp(
        3306, mysql(b"\xff\xfe" + plant("mysql no text").encode(), plant("mysql tail").encode() * 2)
    )
    mail(plant("mail sender"), MADE["smtp"]["token"] + "@tokens.example.com")
    # A token of another type, which the service answers with an unhandled error.
    mail(plant("mail sender"), MADE["web"]["token"] + "@tokens.example.com")
    mail(plant("mail sender"), plant("mail recipient") + "@example.com")
    tcp(2500, b"\xff\xfe " + plant("smtp bytes").encode() + b"\r\n", b"QUIT\r\n")
    zone = MADE["dns"]["hostname"]
    dns(f"{plant('dns data')}.{zone}".encode())
    dns(f"{plant('dns no token')}.example.org".encode())
    dns(f"{plant('dns unknown token')}.{'b' * 25}.tokens.example.com".encode())
    dns(b"\xff" + plant("dns bytes").encode() + b".tokens.example.com")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((PEER, 0))
        # a message of no known key, and one with an operation code nobody uses
        s.sendto(
            b"\x01\x00\x00\x00" + plant("wireguard").encode() + bytes(120), ("127.0.0.1", 51820)
        )
        s.sendto(b"\x12\x34\x78\x00" + bytes(8), ("127.0.0.1", 5354))
    tcp(6443, plant("kubeconfig channel").encode())


def wait_for(port: int, process: subprocess.Popen) -> None:
    until = time.monotonic() + 90
    while time.monotonic() < until and process.poll() is None:
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return
        except OSError:
            time.sleep(0.2)
    raise AssertionError(f"nothing listens on {port}")


# What the two processes have to say about the requests above.
FRONTEND_LINES = (
    "Token generate request received: web",
    "Token generate request received: unknown type",
    '"POST /generate HTTP/1.1" 200',
    '"GET /manage HTTP/1.1" 200',
    '"GET /manage HTTP/1.1" 403',
    '"GET /history HTTP/1.1" 200',
    "(its message is left out)",
)
SWITCHBOARD_LINES = (
    "request answered: GET 200",
    "request answered: POST 200",
    "MySQL query received",
    "Got an email",
    "DNS query received",
    "Dispatch of an alert finished",
    "a library reported something (its message is left out)",
    "Traceback: ValueError (its message is left out)",
    "channel_input_smtp.py",
)
ALERTED = ("memo of web", "user agent, web", "memo of my_sql", "memo of dns")
RECORDED = ("web", "dns", "my_sql", "smtp")


def missing_lines(folder: Path) -> list[str]:
    wanted = {"frontend.out": FRONTEND_LINES}
    wanted |= dict.fromkeys(("switchboard.out", "switchboard.log"), SWITCHBOARD_LINES)
    missing = []
    for name, lines in wanted.items():
        path = folder / name
        text = path.read_text(errors="replace") if path.exists() else ""
        missing += [f"{name}: {line}" for line in lines if line not in text]
    return missing


def missing_alerts() -> list[str]:
    alerts = "\n".join(ALERTS)
    return [
        where for value, where in list(PLANTED.items()) if where in ALERTED and value not in alerts
    ]


# A handled error in a line of the service (both log systems) and a failure given to an errback.
PROBE = """
import logging
import sys

from canarytokens import output_lines
from twisted.logger import Logger, globalLogBeginner, textFileLogObserver
from twisted.python.failure import Failure

output_lines.switchboard()
globalLogBeginner.beginLoggingTo([textFileLogObserver(sys.stdout)], redirectStandardIO=False)
try:
    raise ValueError("zzprobe" + "value")
except ValueError:
    Logger("canarytokens.probe").error("a line of the service")
    logging.getLogger("canarytokens.probe").error("a second line")
    print(repr(Failure()))
"""
PROBE_LINES = {
    "twisted": r"a line of the service \[ValueError at <string>:\d+\]$",
    "logging": r"a second line \[ValueError at <string>:\d+\]$",
    "failure": r"^<Failure ValueError at <string>:\d+>$",
}


def recorded_hits() -> None:
    for kind in RECORDED:
        pair = f"?token={MADE[kind]['token']}&auth={MADE[kind]['auth_token']}"
        status, out = call(API + "/history" + pair)
        HITS[kind] = len(json.loads(out)["history"]["hits"]) if status == 200 else 0


def settle(folder: Path) -> None:
    """Alerts are sent from threads: wait until they are there, at most a minute."""
    until = time.monotonic() + 60
    while time.monotonic() < until:
        recorded_hits()
        if all(HITS.values()) and not missing_alerts() and not missing_lines(folder):
            break
        time.sleep(1)
    time.sleep(3)  # whatever is still being written


def run_service() -> None:
    folder = Path(tempfile.mkdtemp())
    python = Path(sys.executable)
    commands = {
        "redis": (["redis-server", "--save", "", "--dir", str(folder)], folder, 6379),
        "frontend": (
            [str(python), "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", "8082"],
            Path("/srv/frontend"),
            8082,
        ),
        "switchboard": (
            [
                str(python.with_name("twistd")),
                "-noy",
                "switchboard.tac",
                f"--pidfile={folder}/switchboard.pid",
            ],
            Path("/srv/switchboard"),
            8083,
        ),
    }
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 9000), Hook)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    processes = []
    try:
        for name, (command, cwd, port) in commands.items():
            with (folder / f"{name}.out").open("wb") as out:
                environment = os.environ | {"LOG_FILE": str(folder / f"{name}.log")}
                processes.append(
                    subprocess.Popen(
                        command, cwd=cwd, env=environment, stdout=out, stderr=subprocess.STDOUT
                    )
                )
            try:
                wait_for(port, processes[-1])
            except AssertionError:
                # Nothing has been sent yet, so the start-up output holds no planted value.
                print((folder / f"{name}.out").read_text(errors="replace")[-4000:])
                raise
        create_requests()
        visits()
        other_channels()
        settle(folder)
    finally:
        for process in reversed(processes):
            process.terminate()
        for process in processes:
            process.wait(timeout=30)
        server.shutdown()
        MISSING.extend(missing_lines(folder))
        for name in ("frontend", "switchboard"):
            for suffix in ("out", "log"):
                path = folder / f"{name}.{suffix}"
                if path.exists():
                    OUTPUT[f"{name}.{suffix}"] = path.read_text(errors="replace")


class Output(unittest.TestCase):
    def test_nothing_planted_is_written(self):
        found = {
            (stream, where)
            for stream, text in OUTPUT.items()
            for value, where in PLANTED.items()
            if value.lower() in text.lower()
        }
        # Only the names of the places, never a line: a line holds what was planted.
        self.assertEqual(sorted(found), [])

    def test_the_lines_still_say_what_happened(self):
        self.assertEqual(MISSING, [])

    def test_a_handled_error_says_its_kind_and_place(self):
        # In a process of its own: output_lines changes logging for the whole process.
        done = subprocess.run(
            [sys.executable, "-c", PROBE], cwd="/srv", capture_output=True, text=True, timeout=60
        )
        output = done.stdout + done.stderr
        found = {
            name: bool(re.search(line, output, re.MULTILINE)) for name, line in PROBE_LINES.items()
        }
        self.assertEqual(found, dict.fromkeys(PROBE_LINES, True))
        self.assertNotIn("zzprobe", output)

    def test_hits_are_recorded_and_alerted_as_before(self):
        self.assertEqual(missing_alerts(), [])
        self.assertEqual(
            {kind: hits > 0 for kind, hits in HITS.items()}, dict.fromkeys(RECORDED, True)
        )


def main() -> int:
    run_service()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Output)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
