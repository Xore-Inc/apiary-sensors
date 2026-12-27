"""The sensor's log: one JSON line per event, bounded.

What is written, so that a flood costs disk by the minute and not by the request:

- a request that reads, browses, changes or signs in, from a tracked source, is written, up to a
  number an hour, whatever else is going on;
- every other event has a rate per source and one in all, and a budget of bytes a day;
- what is not written is counted and reported in summaries, made and written one at a time.

A source is one IPv4 address or one IPv6 /64. When the table of sources is full, further ones are
limited and counted by network, as numbers only.
"""

from __future__ import annotations

import ipaddress
import json
import os
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

# A line is at most this long; lists are shortened from the end until it fits.
MAX_LINE = 16 << 10

# What a visitor does beyond looking for the server: these are written even in a flood.
IMPORTANT = frozenset(
    "ActivateSession Read Browse TranslateBrowsePathsToNodeIds Write HistoryRead HistoryUpdate Call "
    "AddNodes DeleteNodes AddReferences DeleteReferences RegisterServer RegisterServer2".split()
)
# Attempts to change something, or to sign in with a name: described in a summary as well.
CHANGES = frozenset(
    "Write HistoryUpdate Call AddNodes DeleteNodes AddReferences DeleteReferences RegisterServer RegisterServer2".split()
)
MAX_DESCRIBED = 10


@dataclass(frozen=True)
class Rates:
    source_burst: float = 100
    source_per_second: float = 1
    total_burst: float = 1000
    total_per_second: float = 20
    important: int = 20  # of a tracked source, written each hour
    sources: int = 1024  # tracked at once
    daily_bytes: int = 2 << 30


def source_key(address: str) -> str:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.version == 6:
        return str(ipaddress.ip_network((int(ip) >> 64 << 64, 64)))
    return str(ip)


def range_key(address: str, narrow: bool) -> str:
    """The network an address is counted under: a /24 or /48, or, when there are too many of
    those as well, a /8 or /12, of which there are only so many."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return ""
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    bits = (48 if narrow else 12) if ip.version == 6 else (24 if narrow else 8)
    return str(ipaddress.ip_network(f"{ip}/{bits}", strict=False))


class Bucket:
    __slots__ = ("seen", "tokens")

    def __init__(self) -> None:
        self.tokens = 0.0
        self.seen: float | None = None

    def take(self, now: float, burst: float, per_second: float) -> bool:
        self.tokens = (
            burst if self.seen is None else min(burst, self.tokens + (now - self.seen) * per_second)
        )
        self.seen = now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True


@dataclass
class Account:
    """One source, or one network for the addresses the table has no room for."""

    rate: Bucket = field(default_factory=Bucket)
    seen: float = 0.0
    hour: float | None = None
    important: int = 0
    address: str = ""
    suppressed: int = 0
    operations: dict[str, int] = field(default_factory=dict)
    described: list[str] = field(default_factory=list)

    def count(self, event: dict, describe: bool) -> None:
        self.address = event.get("src_ip", "")
        self.suppressed += 1
        name = event.get("operation") or event.get("event", "")
        self.operations[name] = self.operations.get(name, 0) + 1
        if (
            describe
            and len(self.described) < MAX_DESCRIBED
            and (name in CHANGES or "username" in event)
        ):
            self.described.append(description(name, event))

    def summary(self, reason: str) -> dict:
        event = {
            "event": "flood",
            "src_ip": self.address,
            "suppressed": self.suppressed,
            "suppressed_operations": sorted(f"{k}={v}" for k, v in self.operations.items()),
            "reason": reason,
        }
        if self.described:
            event["suppressed_changes"] = self.described
        self.suppressed, self.operations, self.described = 0, {}, []
        return event


def description(name: str, event: dict) -> str:
    """One entry of a summary. What the visitor sent is quoted, so that it cannot pass for a
    further field, and cut, so that ten entries fit a line."""
    text = name
    for key in ("node_ids", "values", "username"):
        if key in event:
            text += f" {key}={json.dumps(event[key], ensure_ascii=False)[:300]}"
    return text


def encode(event: dict) -> bytes:
    while True:
        line = (json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
            "utf-8", "replace"
        )
        if len(line) <= MAX_LINE:
            return line
        lists = [k for k, v in event.items() if isinstance(v, list) and v]
        if not lists:
            return line[: MAX_LINE - 1] + b"\n"
        longest = max(lists, key=lambda k: len(json.dumps(event[k], ensure_ascii=False)))
        event = {
            **event,
            longest: event[longest][: len(event[longest]) * 3 // 4],
            "shortened": True,
        }


class Budget:
    def __init__(self, rates: Rates = Rates(), clock=time.time) -> None:
        self.rates, self.clock = rates, clock
        self.total = Bucket()
        self.sources: dict[str, Account] = {}
        self.networks: dict[str, Account] = {}
        self.day, self.spent, self.drained = "", 0, 0.0

    def _account(self, address: str) -> tuple[Account, bool]:
        key = source_key(address)
        if account := self.sources.get(key):
            return account, True
        if len(self.sources) < self.rates.sources:
            account = self.sources[key] = Account()
            return account, True
        key = range_key(address, True)
        if key not in self.networks and len(self.networks) >= self.rates.sources:
            key = range_key(address, False)
        account = self.networks.get(key)
        if account is None:
            account = self.networks[key] = Account()
        return account, False

    def used_up(self, now: float) -> bool:
        day = datetime.fromtimestamp(now, UTC).date().isoformat()
        if day != self.day:
            self.day, self.spent = day, 0
        return self.spent >= self.rates.daily_bytes

    def spend(self, n: int) -> bool:
        """Count a written line; True once, when with it the day's bytes are gone."""
        if self.used_up(self.clock()):
            return False
        self.spent += n
        return self.spent >= self.rates.daily_bytes

    def admit(self, event: dict) -> dict | None:
        """The event as it is to be written, or None when it is only counted."""
        now, rates = self.clock(), self.rates
        account, tracked = self._account(event.get("src_ip", ""))
        account.seen = now
        over = self.used_up(now)
        # The guarantee comes on top of the rates: past it, a request is treated like any other.
        if tracked and event.get("operation") in IMPORTANT:
            if account.hour is None or now - account.hour >= 3600:
                account.hour, account.important = now, 0
            if account.important < rates.important:
                account.important += 1
                if over:  # past the budget without its lists
                    event = {k: v for k, v in event.items() if not isinstance(v, list)} | {
                        "shortened": True
                    }
                return event
        if (
            not over
            and account.rate.take(now, rates.source_burst, rates.source_per_second)
            and self.total.take(now, rates.total_burst, rates.total_per_second)
        ):
            return event
        account.count(event, tracked)
        return None

    def drain(self, final: bool, write) -> None:
        """Write one summary for every account that lost events, and forget idle accounts. Past
        the day's budget the summaries come once an hour; final asks for all."""
        now = self.clock()
        if not final and self.used_up(now) and now - self.drained < 3600:
            return
        self.drained = now
        quiet = self.rates.source_burst / self.rates.source_per_second
        for accounts, network in ((self.sources, False), (self.networks, True)):
            for key, account in list(accounts.items()):
                if account.suppressed:
                    if network:
                        summary = account.summary(
                            "events of more sources than are tracked, counted by network"
                        )
                        summary["last_src_ip"] = summary.pop("src_ip")
                        summary["src_net"] = key
                    else:
                        summary = account.summary("events above the limits, counted only")
                    write(summary)
                elif now - account.seen > quiet and (
                    not account.important or now - account.hour >= 3600
                ):
                    del accounts[key]


class Logger:
    """Appends to stdout and to one file, setting a full file aside and keeping the newest few."""

    def __init__(
        self,
        path: str | None,
        static: dict,
        max_bytes: int = 64 << 20,
        keep: int = 8,
        budget: Budget | None = None,
        out=None,
    ) -> None:
        self.static, self.max_bytes, self.keep = static, max_bytes, keep
        self.budget = budget or Budget()
        self.out = out if out is not None else sys.stdout.buffer
        self.path = Path(path) if path else None
        self.file = None
        self._open()

    def _open(self) -> None:
        if not self.path:
            return
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            self.file = os.fdopen(fd, "ab", buffering=0)
        except OSError as error:
            print(f"log file unavailable, stdout only: {error}", file=sys.stderr)
            self.file = None

    def _rotate(self) -> None:
        self.file.close()
        stamp = f"{self.path.name}.{datetime.now(UTC):%Y%m%d-%H%M%S}"
        target, n = self.path.with_name(stamp), 2
        while target.exists():
            target, n = self.path.with_name(f"{stamp}.{n:09d}"), n + 1
        try:
            self.path.rename(target)
            for old in sorted(self.path.parent.glob(self.path.name + ".*"))[: -self.keep]:
                old.unlink()
        except OSError as error:
            print(f"log rotation failed: {error}", file=sys.stderr)
        self._open()

    def _put(self, event: dict) -> bool:
        line = encode(
            {"time": datetime.now(UTC).isoformat().replace("+00:00", "Z"), **self.static, **event}
        )
        self.out.write(line)
        self.out.flush()
        if self.file and self.file.tell() >= self.max_bytes:
            self._rotate()
        if self.file:
            self.file.write(line)
        return self.budget.spend(len(line))

    def write(self, event: dict) -> None:
        if self._put(event):
            self._put(
                {
                    "event": "flood",
                    "reason": "daily log budget used up: until midnight UTC only first "
                    "requests are written, summaries come hourly",
                }
            )

    def emit(self, event: dict) -> None:
        if (admitted := self.budget.admit(event)) is not None:
            self.write(admitted)

    def flush(self, final: bool) -> None:
        self.budget.drain(final, self.write)
