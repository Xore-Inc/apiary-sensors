#!/usr/bin/env python3
"""The files this repository reads from APIARY, pinned by commit and hash (contracts/apiary.json).

fetch DIR     download them into DIR and check their hashes
pin COMMIT    move the pin to another APIARY commit
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

LOCK = Path(__file__).resolve().parent.parent / "contracts" / "apiary.json"


def download(commit: str, path: str) -> bytes:
    url = f"https://raw.githubusercontent.com/Xore-Inc/APIARY/{commit}/{path}"
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 - fixed https host
                return r.read()
        except (urllib.error.URLError, TimeoutError) as e:
            if getattr(e, "code", 0) == 404 or attempt == 3:
                raise SystemExit(f"{url}: {e}") from e
            time.sleep(2**attempt)
    raise AssertionError


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("fetch").add_argument("dir", type=Path)
    sub.add_parser("pin").add_argument("commit")
    args = ap.parse_args()
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    if args.cmd == "pin":
        if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
            raise SystemExit("pin needs a full commit id")
        lock["commit"] = args.commit
        for path in lock["files"]:
            lock["files"][path] = hashlib.sha256(download(args.commit, path)).hexdigest()
        LOCK.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
        return 0
    for path, want in lock["files"].items():
        data = download(lock["commit"], path)
        if (have := hashlib.sha256(data).hexdigest()) != want:
            raise SystemExit(f"{path} at {lock['commit']}: sha256 {have}, pinned {want}")
        target = args.dir / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
