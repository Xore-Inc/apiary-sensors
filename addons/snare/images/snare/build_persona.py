#!/usr/bin/env python3
"""Build SNARE's content-addressed page store from the fictional persona."""

import hashlib
import json
import os
import re
import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

HOST = "portal.meridian.example"
SOURCE = Path("/tmp/persona")  # noqa: S108 - build-time path inside the image
DESTINATION = Path("/opt/persona-pages") / HOST

# Files under persona/well-known/, served at /.well-known/<name>. They are documents
# only: no form, no callback address, nothing a visitor can send something to.
WELL_KNOWN = {
    "security.txt": "text/plain; charset=utf-8",
    "embodiment.json": "application/json",
}

# The portal's public host name, set per installation. security.txt gives its contact
# there and is only served when the name is set.
HOST_SETTING = "SNARE_PUBLIC_HOST"
HOST_NAME = re.compile(
    r"(?=.{4,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})"
)
# Names reserved for documentation and local use.
RESERVED = re.compile(
    r"(?:\A|\.)(?:example|invalid|test|local|localhost|example\.(?:com|net|org))\Z"
)


def public_host(value):
    """The configured name in lower case, or None when it is not a public host name."""
    name = value.strip().lower()
    return name if HOST_NAME.fullmatch(name) and not RESERVED.search(name) else None


def expiry(today):
    """The next 1 January or 1 July at least 120 days ahead. RFC 9116 asks for less than a year."""
    earliest = today + timedelta(days=120)
    return min(
        day
        for year in (earliest.year, earliest.year + 1)
        for day in (date(year, 1, 1), date(year, 7, 1))
        if day >= earliest
    )


def response_headers(content_type):
    return [
        {"Content-Type": content_type},
        {"Server": "nginx/1.22.1"},
        {"X-Frame-Options": "SAMEORIGIN"},
        {"Referrer-Policy": "strict-origin-when-cross-origin"},
    ]


def store(destination, content, content_type):
    digest = hashlib.md5(
        content, usedforsecurity=False
    ).hexdigest()  # SNARE's on-disk format uses MD5 names.
    (destination / digest).write_bytes(content)
    return {"hash": digest, "headers": response_headers(content_type)}


def build(source=SOURCE, destination=DESTINATION, now=None, setting=""):
    destination.mkdir(parents=True, exist_ok=True)
    index = store(destination, (source / "index.html").read_bytes(), "text/html; charset=utf-8")
    meta = {"/": index, "/index.html": index, "/status_404": index}

    host = public_host(setting)
    if host is None:
        reason = "is not set" if not setting.strip() else "is not a public host name"
        print(f"security.txt is not served: {HOST_SETTING} {reason}", file=sys.stderr)
    values = {
        "{host}": host,
        "{expires}": expiry((now or datetime.now(UTC)).date()).strftime("%Y-%m-%dT00:00:00Z"),
    }
    for name, content_type in WELL_KNOWN.items():
        content = (source / "well-known" / name).read_bytes()
        if b"{host}" in content and host is None:
            continue
        for placeholder, value in values.items():
            if value is not None:
                content = content.replace(placeholder.encode(), value.encode())
        meta[f"/.well-known/{name}"] = store(destination, content, content_type)

    (destination / "meta.json").write_text(json.dumps(meta), encoding="utf-8")


if __name__ == "__main__":
    build(setting=os.environ.get(HOST_SETTING, ""))
