#!/usr/bin/env python3
"""Build SNARE's content-addressed page store from the fictional persona."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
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


def build(source=SOURCE, destination=DESTINATION, now=None):
    destination.mkdir(parents=True, exist_ok=True)
    index = store(destination, (source / "index.html").read_bytes(), "text/html; charset=utf-8")
    meta = {"/": index, "/index.html": index, "/status_404": index}

    # RFC 9116 asks for an expiry less than a year away.
    expires = (now or datetime.now(UTC)) + timedelta(days=300)
    for name, content_type in WELL_KNOWN.items():
        content = (source / "well-known" / name).read_bytes()
        content = content.replace(b"{expires}", expires.strftime("%Y-%m-%dT00:00:00Z").encode())
        meta[f"/.well-known/{name}"] = store(destination, content, content_type)

    (destination / "meta.json").write_text(json.dumps(meta), encoding="utf-8")


if __name__ == "__main__":
    build()
