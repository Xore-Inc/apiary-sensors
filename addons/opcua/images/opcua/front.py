"""The network side: the PROXY header, limits on connections, sizes and time, and one message at
a time into the protocol. A message's size is checked from its first eight bytes, before anything
of its body is read. A source gets a share of the server's time; past it, its messages wait."""

from __future__ import annotations

import asyncio
import fcntl
import ipaddress
import secrets
import socket
import struct
import termios
import time

from asyncua import ua
from asyncua.common.connection import TransportLimits
from asyncua.common.utils import Buffer, ServiceError
from asyncua.ua.ua_binary import header_from_binary, struct_from_binary, uatcp_to_binary
from eventlog import source_key
from processor import MAX_RESPONSE, Processor, clean

# A request of this server's clients is a few hundred bytes; decoding one is the work a visitor
# can ask for, so a chunk and a whole request are small. Answers go out in larger chunks.
MAX_REQUEST = 16 << 10
MAX_SEND_CHUNK = 64 << 10
# What a connection may have unsent in the kernel and in the program before the next request waits.
SEND_BUFFER = 64 << 10
# What the kernel may keep unread for a connection. A source past its share is not read for a
# while, and what it keeps sending is charged to this container, megabytes a connection otherwise.
RECEIVE_BUFFER = 64 << 10
TYPES = (b"HEL", b"OPN", b"MSG", b"CLO")


class Limits:
    connections = 64
    per_source = 8
    sessions = 50
    sessions_per_source = 4
    header_seconds = 10.0  # for the PROXY header and the Hello
    message_seconds = 30.0  # for the body of a message once announced
    idle_seconds = 120.0
    send_seconds = 10.0  # for an answer to be taken
    life_seconds = 600.0
    messages = 1000  # per connection
    share = 0.1  # of each second, the work one source may keep asking for
    burst = 0.5  # seconds of work it may ask for at once
    sources = 4096  # remembered for their share


def transport_limits() -> TransportLimits:
    """The library's limits, which also cut its answers into chunks. Requests are bounded here."""
    return TransportLimits(
        max_recv_buffer=MAX_REQUEST,
        max_send_buffer=MAX_SEND_CHUNK,
        max_chunk_count=MAX_RESPONSE // 8192 + 2,
        max_message_size=MAX_RESPONSE + MAX_SEND_CHUNK,
    )


async def read_proxy(reader: asyncio.StreamReader) -> tuple[str, int]:
    """The visitor's address from the PROXY v1 line portbridge puts first."""
    line = await reader.readuntil(b"\r\n")
    fields = line[:-2].split(b" ")
    if (
        len(line) > 107
        or len(fields) != 6
        or fields[0] != b"PROXY"
        or fields[1] not in (b"TCP4", b"TCP6")
    ):
        raise ValueError("no PROXY line")
    address = ipaddress.ip_address(fields[2].decode("ascii"))
    port = int(fields[4])
    if not 0 <= port <= 65535:
        raise ValueError("port out of range")
    return str(address), port


class Adapter:
    """What the protocol writes to: the connection, with the visitor's address as its peer."""

    def __init__(self, writer: asyncio.StreamWriter, peer: tuple[str, int]) -> None:
        self.writer, self.peer = writer, peer

    def get_extra_info(self, name: str, default=None):
        return self.peer if name == "peername" else self.writer.get_extra_info(name, default)

    def write(self, data: bytes) -> None:
        if data[:3] == b"ERR":  # the code alone, without the library's own wording
            data = data[:4] + struct.pack("<I", 16) + data[8:12] + struct.pack("<i", -1)
        self.writer.write(data)


def unsent(writer: asyncio.StreamWriter) -> int:
    """Bytes the other side has not taken: in the program, and in the kernel until acknowledged."""
    sock = writer.get_extra_info("socket")
    if sock is None or sock.fileno() < 0:
        return 0
    try:
        (queued,) = struct.unpack("i", fcntl.ioctl(sock.fileno(), termios.TIOCOUTQ, bytes(4)))
    except OSError:
        return 0
    return queued + writer.transport.get_write_buffer_size()


class Front:
    def __init__(self, server, log, proxy: bool, limits: Limits | None = None) -> None:
        self.server, self.log, self.proxy = server, log, proxy
        self.limits = limits or Limits()
        self.open: dict[str, int] = {}
        self.total = 0
        self.processors: dict[Processor, str] = {}
        self.credit: dict[str, tuple[float, float]] = {}  # seconds of work left, and when

    def _spend(self, key: str, seconds: float = 0.0) -> float:
        """Take a source's work off its share; how long it now has to wait."""
        now, limits = time.monotonic(), self.limits
        credit, at = self.credit.get(key, (limits.burst, now))
        credit = min(limits.burst, credit + (now - at) * limits.share) - seconds
        if key not in self.credit and len(self.credit) >= limits.sources:
            self.credit = {
                k: (c, t)
                for k, (c, t) in self.credit.items()
                if c + (now - t) * limits.share < limits.burst
            }
        self.credit[key] = (credit, now)
        return max(0.0, -credit) / limits.share

    def _allow_session(self, key: str):
        def allow() -> bool:
            with_session = [k for p, k in self.processors.items() if p.session is not None]
            return (
                len(with_session) < self.limits.sessions
                and with_session.count(key) < self.limits.sessions_per_source
            )

        return allow

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        session, peer = secrets.token_hex(6), ("", 0)

        def report(event: dict) -> None:
            self.log.emit({"src_ip": peer[0], "src_port": peer[1], "session": session, **event})

        key = None
        gone = False  # the other side does not take what it was sent
        sock = writer.get_extra_info("socket")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SEND_BUFFER)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RECEIVE_BUFFER)
        writer.transport.set_write_buffer_limits(high=SEND_BUFFER)
        try:
            async with asyncio.timeout(self.limits.header_seconds):
                if self.proxy:
                    peer = await read_proxy(reader)
                else:
                    peer = writer.get_extra_info("peername")[:2]
            if (
                self.total >= self.limits.connections
                or self.open.get(source_key(peer[0]), 0) >= self.limits.per_source
            ):
                report({"event": "rejected", "reason": "too many connections"})
                return
            key = source_key(peer[0])
            self.total += 1
            self.open[key] = self.open.get(key, 0) + 1
            async with asyncio.timeout(self.limits.life_seconds):
                await self._talk(reader, writer, peer, key, report)
        except asyncio.IncompleteReadError as error:
            if error.partial:
                report({"event": "aborted", "reason": "connection ended inside a message"})
        except TimeoutError:
            gone = True
            report({"event": "aborted", "reason": "too slow or too long"})
        except (ValueError, asyncio.LimitOverrunError) as error:
            report({"event": "opcua_malformed", "reason": clean(error)})
        except (ConnectionError, OSError):
            pass
        except Exception as error:  # a visitor's bytes must never end the server
            report({"event": "handler_error", "reason": clean(type(error).__name__)})
        finally:
            try:
                # The connection counts until its answers are taken, or is reset.
                if not gone and not await self._taken(writer):
                    gone = True
                    report({"event": "aborted", "reason": "answers not taken"})
            finally:
                if key is not None:
                    self.total -= 1
                    self.open[key] -= 1
                    if not self.open[key]:
                        del self.open[key]
                self._close(writer, gone)

    async def _taken(self, writer: asyncio.StreamWriter) -> bool:
        """Whether the other side takes what it was sent in the time an answer has."""
        loop = asyncio.get_running_loop()
        end = loop.time() + self.limits.send_seconds
        while unsent(writer):
            if loop.time() > end:
                return False
            await asyncio.sleep(0.05)
        return True

    def _close(self, writer: asyncio.StreamWriter, gone: bool) -> None:
        """End a connection. One that did not take its answers is reset: a plain close would
        leave them in the kernel, on this server's account."""
        if gone:
            sock = writer.get_extra_info("socket")
            if sock is not None and sock.fileno() >= 0:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            writer.transport.abort()
        else:
            writer.close()

    async def _talk(self, reader, writer, peer, key, report) -> None:
        processor = Processor(
            self.server.iserver,
            Adapter(writer, peer),
            transport_limits(),
            self._allow_session(key),
            report,
        )
        processor.set_policies(self.server._policies)
        self.processors[processor] = key
        pending = 0  # bytes of a request still arriving in chunks
        try:
            for n in range(self.limits.messages):
                wait = self.limits.header_seconds if n == 0 else self.limits.idle_seconds
                async with asyncio.timeout(wait):
                    head = await reader.readexactly(8)
                kind, chunk, size = struct.unpack("<3scI", head)
                if (
                    kind not in TYPES
                    or chunk not in (b"F", b"C", b"A")
                    or (n == 0 and kind != b"HEL")
                ):
                    self._error(writer, ua.StatusCodes.BadTcpMessageTypeInvalid)
                    report(
                        {
                            "event": "opcua_malformed",
                            "reason": "not an OPC UA message",
                            "bytes": clean(head.hex()),
                        }
                    )
                    return
                pending += size
                if not 8 < size <= MAX_REQUEST or pending > MAX_REQUEST:
                    self._error(writer, ua.StatusCodes.BadTcpMessageTooLarge)
                    report(
                        {"event": "rejected", "reason": "announced size too large", "size": size}
                    )
                    return
                async with asyncio.timeout(self.limits.message_seconds):
                    body = await reader.readexactly(size - 8)
                buffer = Buffer(head + body)
                while wait := self._spend(key):
                    await asyncio.sleep(wait)
                about = self._hello(buffer.copy()) if kind == b"HEL" else {}
                try:
                    # (The header reader takes its bytes off the buffer.)
                    began = time.monotonic()
                    try:
                        going = await processor.process(header_from_binary(buffer), buffer)
                    finally:
                        self._spend(key, time.monotonic() - began)
                except (ua.UaError, ua.UaStatusCodeError, ServiceError) as error:
                    code = getattr(error, "code", ua.StatusCodes.BadDecodingError)
                    if str(error).startswith("No matching policy"):  # the library names no status
                        code = ua.StatusCodes.BadSecurityPolicyRejected
                    self._error(writer, code)
                    report(
                        {
                            **self._channel(kind, about),
                            "event": "rejected",
                            "status": clean(ua.StatusCode(code).name),
                        }
                    )
                    return
                if kind == b"HEL":
                    report(about)
                elif kind == b"OPN" or kind == b"CLO":
                    report(self._channel(kind, about))
                if not going:
                    return
                if chunk != b"C":
                    pending = 0
                async with asyncio.timeout(self.limits.send_seconds):
                    await writer.drain()
            report({"event": "rejected", "reason": "too many messages on one connection"})
        finally:
            del self.processors[processor]
            await processor.close()

    def _channel(self, kind: bytes, about: dict) -> dict:
        """The event of a message the library handles itself, beside the service requests."""
        names = {b"OPN": "OpenSecureChannel", b"CLO": "CloseSecureChannel"}
        if kind not in names:
            return about or {"event": "rejected", "operation": kind.decode()}
        return {"event": "opcua_request", "operation": names[kind], "status": "Good"}

    def _hello(self, buffer: Buffer) -> dict:
        try:
            header_from_binary(buffer)
            url = struct_from_binary(ua.Hello, buffer).EndpointUrl
        except Exception:
            url = ""
        return {"event": "hello", "endpoint_url": clean(url or "")}

    def _error(self, writer: asyncio.StreamWriter, code: int) -> None:
        message = ua.ErrorMessage(ua.StatusCode(code), "")
        writer.write(uatcp_to_binary(ua.MessageType.Error, message))
