#!/usr/bin/env python3
"""Fail when a timestamp that ends in Z is written from local time.

Everything downstream reads a Z as UTC, and some sensors run in another time zone on purpose.
So every line that formats such a stamp must name a UTC source (time.gmtime(), an aware
datetime, `date -u`) or carry the comment `utc-verified: <reason>`. Only single-line calls
are checked, and only writing, not parsing.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {"vendor", "node_modules"}
MAX_BYTES = 2_000_000

# Emission sites: a Python/C-family strftime(...) call on this line whose
# format string carries the Z claim.
STRFTIME_LINE = re.compile(r"\bstrftime\s*\(")
# Shell `date` carrying the same format. Matched on any line touching date
# and %SZ together, so prose examples get policed right along with code.
DATE_LINE = re.compile(r"\bdate\b")
# Explicit UTC sources acceptable on the same logical line.
PY_OK = re.compile(r"\bgmtime\b|timezone\.utc|\b\w+\.UTC\b|[(,=]\s*UTC\b|\butcnow\b")
SH_OK = re.compile(r"\bdate\s+(?:-[a-zA-Z]*u|--utc)")
# Inline exemption: the reason travels with the excused line.
WAIVER = "utc-verified"


def tracked_files() -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return [
        Path(line)
        for line in result.stdout.splitlines()
        if line and SKIP_DIRS.isdisjoint(Path(line).parts)
    ]


def line_findings(rel: str, lineno: int, text: str) -> list[str]:
    where = f"{rel}:{lineno}"
    if WAIVER in text or "%SZ" not in text:
        return []
    # Python/C-family emission call...
    py_rule = bool(STRFTIME_LINE.search(text))
    # ...or a shell `date`. Excluded when the line already matched the
    # Python rule, so one call cannot be policed twice.
    sh_rule = bool(DATE_LINE.search(text)) and not py_rule
    if not (py_rule or sh_rule):
        return []
    if PY_OK.search(text) or SH_OK.search(text):
        return []
    return [
        f"{where}: Z-suffixed stamp rendered without an explicit UTC "
        f"source (gmtime/timezone.utc/date -u), or a utc-verified waiver: {text.strip()}"
    ]


def main() -> int:
    findings: list[str] = []
    scanned = 0
    for path in tracked_files():
        rel = path.as_posix()
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if len(raw.encode("utf-8", errors="replace")) > MAX_BYTES:
            continue
        scanned += 1
        for lineno, text in enumerate(raw.splitlines(), start=1):
            findings.extend(line_findings(rel, lineno, text))

    if findings:
        print("Timestamp UTC-source check failed:", file=sys.stderr)
        for finding in findings:
            print(f"  - {finding}", file=sys.stderr)
        print(
            f"{len(findings)} finding(s) across {scanned} scanned files.",
            file=sys.stderr,
        )
        return 1
    print(f"Timestamp UTC-source check passed ({scanned} files scanned).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
