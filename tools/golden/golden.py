#!/usr/bin/env python3
"""Helpers for addons/tests/test_golden.sh (#4112): turn real Filebeat output and
real ingest-pipeline output into canonical, comparable documents.

  golden.py filebeat CONFIG EVENTS_FILE > filebeat.ndjson
      Filebeat file-output events -> canonical events. Drops @metadata, sets the
      per-run fields to fixed values (@timestamp read time, host.name = container
      id, log.file.inode / device_id), adds `_golden_index`, the index the
      Elasticsearch output's `indices` rules in CONFIG route the event to
      (date suffix kept as the literal pattern).
  golden.py coverage filebeat.ndjson LOGS_DIR
      fails unless each input reading a sample file delivered every line of it.
  golden.py simulate-body filebeat.ndjson > body.json
      canonical events -> a _simulate request body (one doc per event).
  golden.py documents RESPONSE_FILE filebeat.ndjson SETUP_SCRIPT > expected.ndjson
      _simulate response -> canonical documents (the _source after the pipeline; the
      event as shipped where the index has no default pipeline).
  golden.py compare MEANING RELEASED.ndjson CANDIDATE.ndjson [INTENDED]
      what the two sets of documents say about the same input. Bytes may differ; an event,
      a field, a type, a required value, a time or a session grouping that changed fails.

Files are read from addons/ and .golden-work/ (the run's own folder) of this repository only.

Canonical form: one JSON object per line, keys sorted, no spaces; ordered by file and
input, then in input order.
log.file.fingerprint stays: it is a hash of the file's first KiB, not per-run.
"""

from __future__ import annotations

import difflib
import fnmatch
import hashlib
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

import yaml

FIXED_TS = "2000-01-01T00:00:00.000Z"

ROOT = Path(__file__).resolve().parents[2]
FOLDERS = (ROOT / "addons", ROOT / ".golden-work")


def inside(path: str | Path) -> Path:
    """The real path of a file below one of FOLDERS. Any other one ends the run, also
    one that a link or `..` leads to."""
    real = Path(path).resolve()
    if not any(real.is_relative_to(folder) for folder in FOLDERS):
        sys.exit(f"{path}: not below {' or '.join(f.name for f in FOLDERS)} of this repository")
    return real


def read(path: str | Path) -> str:
    return inside(path).read_text(encoding="utf-8")


def canon(doc) -> str:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def index_rules(config_path: str) -> list[tuple[str, dict]]:
    cfg = yaml.safe_load(read(config_path))
    out = []
    for rule in (cfg.get("output.elasticsearch") or {}).get("indices") or []:
        cond = rule.get("when.equals") or (rule.get("when") or {}).get("equals")
        if isinstance(cond, dict):
            out.append((rule["index"], cond))
    return out


def route(event: dict, rules) -> str | None:
    for index, cond in rules:
        if all(event.get(k) == v for k, v in cond.items()):
            return index
    return None


def filebeat(config_path: str, events_path: str) -> None:
    rules = index_rules(config_path)
    events = []
    for line in read(events_path).split("\n"):
        if not line.strip():
            continue
        ev = json.loads(line)
        ev.pop("@metadata", None)
        ev["@timestamp"] = FIXED_TS
        if isinstance(ev.get("host"), dict) and "name" in ev["host"]:
            ev["host"]["name"] = "<filebeat-container>"
        f = (ev.get("log") or {}).get("file") or {}
        for k in ("inode", "device_id"):
            if k in f:
                f[k] = f"<{k}>"
        ev["_golden_index"] = route(ev, rules)
        events.append(ev)
    # Several files and inputs are read at once, in no fixed order between them.
    # A stable sort keeps each one's own order and makes the whole repeatable.
    for ev in sorted(events, key=source_of):
        print(canon(ev))


def source_of(event: dict) -> tuple[str, str]:
    """The file an event was read from and the input (by its logset) that read it."""
    path = ((event.get("log") or {}).get("file") or {}).get("path")
    return str(path), str(event.get("logset"))


def coverage(events_path: str, logs_dir: str) -> None:
    """Every line of every sample file arrives, once from each input that reads the file."""
    seen: dict = {}
    for line in read(events_path).split("\n"):
        if line.strip():
            source = source_of(json.loads(line))
            seen[source] = seen.get(source, 0) + 1
    failed = False
    for file in sorted(p for p in inside(logs_dir).rglob("*") if p.is_file()):
        lines = sum(1 for x in read(file).split("\n") if x.strip())
        # Filebeat sees the folder at /logs.
        path = f"/logs/{file.relative_to(inside(logs_dir)).as_posix()}"
        counts = {logset: n for (p, logset), n in seen.items() if p == path}
        if not counts or any(n != lines for n in counts.values()):
            print(f"{path}: {lines} lines, events per input {counts or 'none'}")
            failed = True
    if failed:
        sys.exit(1)


def simulate_body(path: str) -> None:
    docs = []
    for line in read(path).split("\n"):
        if line.strip():
            ev = json.loads(line)
            index = (ev.pop("_golden_index") or "unrouted").split("%")[0] + "golden"
            docs.append({"_index": index, "_id": str(len(docs)), "_source": ev})
    print(json.dumps({"docs": docs}))


def unpiped_patterns(setup: str) -> list[str]:
    """The index patterns whose template in APIARY's setup script names no default
    pipeline: what Filebeat ships there is stored as it is."""
    found = []
    text = read(setup)
    for body in re.findall(r"<<'JSON'[^\n]*\n(.*?)\nJSON$", text, re.M | re.S):
        try:
            doc = json.loads(body)
        except ValueError:
            continue
        template = doc.get("template") if isinstance(doc, dict) else None
        if template is None or "index_patterns" not in doc:
            continue
        if "index.default_pipeline" not in (template.get("settings") or {}):
            found += doc["index_patterns"]
    return found


def documents(path: str, events_path: str, setup: str) -> None:
    resp = json.loads(read(path))
    text = read(events_path)
    events = [json.loads(x) for x in text.split("\n") if x.strip()]
    unpiped = unpiped_patterns(setup)
    for d, event in zip(resp["docs"], events, strict=True):
        index = (event.pop("_golden_index") or "unrouted").split("%")[0] + "golden"
        if any(fnmatch.fnmatchcase(index, pattern) for pattern in unpiped):
            print(canon(event))
            continue
        if "error" in d:
            print(
                canon({"_golden_error": d["error"].get("type"), "reason": d["error"].get("reason")})
            )
            continue
        print(canon(d["doc"]["_source"]))


# Set by the run, not by the input: never compared.
PER_RUN = ("log.", "host.name", "tags", "@timestamp")


def flatten(doc, prefix: str = "") -> dict:
    out = {}
    for key, value in doc.items():
        if isinstance(value, dict) and value:
            out.update(flatten(value, f"{prefix}{key}."))
        else:
            out[prefix + key] = value
    return out


def instant(value):
    """The point in time a timestamp names, or the value itself if it names none."""
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return value
    return parsed.astimezone(UTC) if parsed.tzinfo else value


def partition(docs: list[dict], field: str) -> list:
    """For each document the first one that shares its value: the grouping, without the value."""
    first: dict = {}
    return [
        first.setdefault(canon(doc[field]), i) if doc.get(field) is not None else None
        for i, doc in enumerate(docs)
    ]


def findings(meaning: dict, released: list[dict], candidate: list[dict]):
    """(failures, notes) between two sets of documents made from the same input."""
    if not candidate:
        return ["no documents"], []
    failures, notes = [], []
    old = [flatten(d) for d in released]
    new = [flatten(d) for d in candidate]
    for i, doc in enumerate(new):
        if "_golden_error" in doc:
            failures.append(f"document {i}: pipeline error {doc['_golden_error']}")
    # One field names an event's kind, or several do where an add-on writes more
    # than one record shape: the ones a document has, together.
    fields = [meaning["event"]] if isinstance(meaning["event"], str) else meaning["event"]

    def kind(doc) -> str:
        return " ".join(str(doc[f]) for f in fields if doc.get(f) is not None) or "None"

    name = lambda docs, i: f"event {i} {kind(docs[i])}"  # noqa: E731
    matcher = difflib.SequenceMatcher(
        a=[kind(d) for d in old], b=[kind(d) for d in new], autojunk=False
    )
    pairs = []
    for tag, a0, a1, b0, b1 in matcher.get_opcodes():
        if tag == "equal":
            pairs += list(zip(range(a0, a1), range(b0, b1), strict=True))
        else:
            failures += [f"{name(old, i)}: missing" for i in range(a0, a1)]
            failures += [f"{name(new, j)}: added event" for j in range(b0, b1)]
    for i, j in pairs:
        a, b, label = old[i], new[j], name(old, i)
        for field in sorted(a.keys() | b.keys()):
            if field.startswith(PER_RUN):
                continue
            if field not in b:
                failures.append(f"{label}: {field} missing")
            elif field not in a:
                notes.append(f"{label}: {field} added")
            elif field in meaning["sessions"]:
                continue  # a generated value; the grouping is compared below
            elif type(a[field]) is not type(b[field]):
                was, now = type(a[field]).__name__, type(b[field]).__name__
                failures.append(f"{label}: {field} type {was} -> {now}")
            elif a[field] != b[field]:
                if field in meaning["times"]:
                    if instant(a[field]) != instant(b[field]):
                        failures.append(f"{label}: {field} time changed")
                elif field in meaning["required"]:
                    failures.append(f"{label}: {field} changed")
                else:
                    notes.append(f"{label}: {field} changed")
    for field in meaning["sessions"]:
        before = partition([old[i] for i, _ in pairs], field)
        after = partition([new[j] for _, j in pairs], field)
        failures += [
            f"{name(old, i)}: {field} groups the events differently"
            for (i, _), x, y in zip(pairs, before, after, strict=True)
            if x is not None and y is not None and x != y
        ]
    return failures, notes


def accepted(path: str | None, released_path: str) -> set[str]:
    """The failures a change declares it means. The declaration names the released file it
    was written against, so it is without effect once that file has changed."""
    if not path or not inside(path).is_file():
        return set()
    lines = [x.strip() for x in read(path).splitlines()]
    lines = [x for x in lines if x and not x.startswith("#")]
    digest = hashlib.sha256(inside(released_path).read_bytes()).hexdigest()
    return set(lines[1:]) if lines and lines[0] == f"released {digest}" else set()


def compare(meaning_path: str, released_path: str, candidate_path: str, intended=None) -> None:
    def load(path):
        return [json.loads(line) for line in read(path).split("\n") if line.strip()]

    meaning = json.loads(read(meaning_path))
    failures, notes = findings(meaning, load(released_path), load(candidate_path))
    allowed = accepted(intended, released_path)
    for line in notes:
        print(f"  note: {line}")
    for line in failures:
        print(f"  {'accepted' if line in allowed else 'FAIL'}: {line}")
    if any(line not in allowed for line in failures):
        digest = hashlib.sha256(inside(released_path).read_bytes()).hexdigest()
        print(
            f"  if meant: list the FAIL lines in the add-on's golden-intended-changes under 'released {digest}'"
        )
        sys.exit(1)


if __name__ == "__main__":
    cmd, *args = sys.argv[1:]
    commands = {
        "filebeat": filebeat,
        "simulate-body": simulate_body,
        "documents": documents,
        "coverage": coverage,
        "compare": compare,
    }
    commands[cmd](*args)
