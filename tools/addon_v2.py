"""Version 2 of an add-on's description: reader, rules, digest and translator.

The format is schema/addon-v2.schema.json and docs/addons/DESCRIPTION.md. schema/cases/ holds
examples every reader has to agree on, in any language; this module is checked against them too.

Nothing here knows an add-on by name. What the translator concludes, it concludes from the
names of the fields (FIELDS) and of the events (ACTIONS, TYPES).
"""

from __future__ import annotations

import hashlib
import json
import re
from functools import cache
from pathlib import Path

SCHEMA = Path(__file__).resolve().parent.parent / "schema" / "addon-v2.schema.json"
VERSION = "apiary.addon/v2"
MAX_BYTES = 64 * 1024
MAX_DEPTH = 12
MAX_WHOLE = 2**53 - 1  # what every JSON reader keeps exact

# ----------------------------------------------------------------------------- reading


class Refused(Exception):
    """The text is not a description this version of the tool can read."""


def _object(pairs: list[tuple[str, object]]) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        twice = sorted({k for k, _ in pairs if sum(k == x for x, _ in pairs) > 1})
        raise Refused(f"key given twice: {twice[0]!r}")
    return out


def _whole(text: str) -> int:
    # The length first: a number of a million digits is refused without being calculated.
    if len(text) > 17 or abs(int(text)) > MAX_WHOLE:
        raise Refused("a number outside of what every reader keeps exact")
    return int(text)


def _no_float(text: str) -> float:
    raise Refused(f"only whole numbers: {text[:20]}")


def _walk(node: object, depth: int = 1) -> None:
    if isinstance(node, str):
        # Checked here and not only by pattern: in some languages `$` also matches in front of a
        # last line break.
        if any(ord(c) < 0x20 or 0x7F <= ord(c) < 0xA0 or 0xD800 <= ord(c) < 0xE000 for c in node):
            raise Refused(f"a control character in {node[:40]!r}")
        return
    if not isinstance(node, (dict, list)):
        return
    if depth > MAX_DEPTH:
        raise Refused(f"nested deeper than {MAX_DEPTH}")
    for child in (*node, *node.values()) if isinstance(node, dict) else node:
        _walk(child, depth + 1)


def read(raw: bytes) -> dict:
    """The one way in. Size, encoding, nesting and doubled keys are settled before the schema."""
    if len(raw) > MAX_BYTES:
        raise Refused(f"larger than {MAX_BYTES} bytes")
    try:
        doc = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_object,
            parse_int=_whole,
            parse_float=_no_float,
            parse_constant=_no_float,
        )
    except UnicodeDecodeError as e:
        raise Refused("not UTF-8") from e
    except RecursionError as e:
        raise Refused(f"nested deeper than {MAX_DEPTH}") from e
    except ValueError as e:
        raise Refused(f"not JSON: {e}") from e
    if not isinstance(doc, dict):
        raise Refused("not an object")
    if doc.get("apiVersion") != VERSION:
        raise Refused(
            f"apiVersion {str(doc.get('apiVersion'))[:40]!r}: this reader knows {VERSION}"
        )
    _walk(doc)
    return doc


def canonical(doc: dict) -> bytes:
    """One byte string per description, however it was written down: keys in order, no spaces,
    nothing escaped that need not be (RFC 8785; keys are ASCII and numbers whole, so this is it)."""
    return json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def digest(doc: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical(doc)).hexdigest()


def text(doc: dict) -> str:
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


# ----------------------------------------------------------------------------- rules

# At most one field each: the platform has one place for them.
ONCE = {"event_time", "event_name", "session", "protocol"} | {
    f"{side}_{what}" for side in ("source", "target") for what in ("address", "port")
}
COMPARED = {"text", "flag", "number", "time", "address", "domain", "link", "checksum"}
SEARCHED = {"text", "domain", "link"}
WITHHELD = "[for administrators]"
ROLES = {
    "account": {"text"},
    "secret": {"secret"},
    "command": {"text"},
    "object": {"text", "link", "domain"},
    "file": {"checksum", "file"},
    "from": {"address", "domain", "link", "text"},
    "to": {"address", "domain", "link", "text"},
}


@cache
def _validator(part: str | None = None):
    import jsonschema

    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    if part:
        schema = {"$ref": f"#/$defs/{part}", "$defs": schema["$defs"]}
    return jsonschema.Draft202012Validator(schema)


def problems(doc: dict) -> list[str]:
    """Why a description that could be read is not accepted; empty when it is."""
    found = sorted(
        f"{'/'.join(map(str, e.absolute_path)) or 'description'}: {e.message[:300]}"
        for e in _validator().iter_errors(doc)
    )
    # The rules below may rely on the shape.
    return found or [*_data_problems(doc), *_service_problems(doc), *_other_problems(doc)]


def _twice(values: list) -> list:
    return sorted({v for v in values if values.count(v) > 1})


def _service_problems(doc: dict) -> list[str]:
    services = doc.get("services", [])
    ids = [s["id"] for s in services]
    out = [f"services: id {x} twice" for x in _twice(ids)]
    at = _twice([f"{s['transport']} {s['port']}" for s in services])
    out += [f"services: {x} twice" for x in at]
    for s in services:
        if "protocol" in s and s["protocol"] not in doc.get("protocols", []):
            out.append(f"service {s['id']}: {s['protocol']} is not one of protocols")
    for f in doc.get("data", {}).get("fields", []):
        for x in (x for part in (f, *f.get("cases", [])) for x in part.get("arrives_on", [])):
            if x not in ids:
                out.append(f"field {f['id']}: no service {x}")
    return out


def _case_problems(field: dict, fields: dict[str, dict]) -> list[str]:
    out = []
    for n, case in enumerate(field.get("cases", []), 1):
        where = f"field {field['id']}: case {n}"
        out += _when_problems(case["when"], fields, where)
        if case.get("meaning") in ONCE:
            out.append(f"{where}: {case['meaning']} is the same field in every record")
        # With the case applied it is a field like any other.
        applied = {k: v for k, v in {**field, **case}.items() if k not in ("cases", "when")}
        out += [f"{where}: {e.message[:200]}" for e in _validator("field").iter_errors(applied)]
    return out


def _when_problems(when: list[dict], fields: dict[str, dict], where: str) -> list[str]:
    out = []
    for c in when:
        if c["field"] not in fields:
            out.append(f"{where}: no field {c['field']}")
        else:
            out += [f"{where}: {p}" for p in _condition_problems(c, fields[c["field"]])]
    return out


def _data_problems(doc: dict) -> list[str]:
    data = doc.get("data")
    if data is None:
        return []
    fields = {f["id"]: f for f in data["fields"]}
    out = [f"fields: id {x} twice" for x in _twice([f["id"] for f in data["fields"]])]
    out += [f"fields: path {x} twice" for x in _twice([f["path"] for f in data["fields"]])]
    meanings = [f["meaning"] for f in data["fields"] if f["meaning"] in ONCE]
    out += [f"fields: more than one field means {x}" for x in _twice(meanings)]
    out += [f"events: id {x} twice" for x in _twice([e["id"] for e in data["events"]])]

    for f in data["fields"]:
        out += _case_problems(f, fields)
    for e in data["events"]:
        where = f"event {e['id']}"
        out += _when_problems(e["when"], fields, where)
        for role, x in e.get("roles", {}).items():
            if x not in fields:
                out.append(f"{where}: no field {x}")
            elif fields[x]["kind"] not in ROLES[role]:
                out.append(f"{where}: a {fields[x]['kind']} cannot be the {role}")

    if sum(v["place"] == "list" for v in data["views"]) > 1:
        out.append("views: more than one list: its columns stand in one table")
    groups = {e["id"] for e in data["events"]}
    for n, v in enumerate(data["views"], 1):
        where = f"view {n}"
        out += [f"{where}: no event {x}" for x in v.get("events", []) if x not in groups]
        for x in (x for c in v.get("columns", []) for x in c["of"]):
            if x not in fields:
                out.append(f"{where}: no field {x}")
                continue
            kind = fields[x]["kind"]
            if v["show"] in ("figures", "lines") and kind != "number":
                out.append(f"{where}: {v['show']} are drawn from numbers, {x} is a {kind}")
            if v["show"] == "figures" and not fields[x].get("adds_up", True):
                out.append(f"{where}: {x} does not add up")
            if v["show"] == "map" and kind != "address":
                out.append(f"{where}: a map is drawn from addresses, {x} is a {kind}")
            if v["show"] == "files" and kind not in ("file", "checksum"):
                out.append(f"{where}: files are listed by file or checksum, {x} is a {kind}")
    return out


def _condition_problems(c: dict, field: dict) -> list[str]:
    kind = field["kind"]
    values = [*c.get("is", []), *c.get("is_not", [])]
    if values and kind not in COMPARED:
        return [f"{c['field']} is a {kind}: only its presence can be a condition"]
    if "contains" in c and kind not in SEARCHED:
        return [f"{c['field']} is a {kind}: nothing can be searched in it"]
    if kind == "flag" and not set(values) <= {"true", "false"}:
        return [f"{c['field']} is a flag: true or false"]
    if kind == "number" and not all(re.fullmatch(r"0|-?[1-9][0-9]{0,15}", v) for v in values):
        return [f"{c['field']} is a number: whole numbers, written plainly"]
    return []


def _other_problems(doc: dict) -> list[str]:
    name, out = doc["name"], []
    if doc.get("recorded_as") == name:
        out.append("recorded_as: that is its own name")
    if any(name in part for part in doc.get("needs", {}).get("parts", [])):
        out.append("needs: it cannot need itself")
    settings = doc.get("settings", [])
    for key in ("id", "sets"):
        out += [f"settings: {key} {x} twice" for x in _twice([s[key] for s in settings])]
    for s in settings:
        where = f"setting {s['id']}"
        if s["kind"] == "number" and not s["min"] <= s["default"] <= s["max"]:
            out.append(f"{where}: min, default and max are not in order")
        if s["kind"] == "text" and len(s["default"]) > s["max_length"]:
            out.append(f"{where}: the default is longer than max_length")
        if s["kind"] == "choice":
            choices = [c["value"] for c in s["choices"]]
            out += [f"{where}: choice {x} twice" for x in _twice(choices)]
            if s["default"] not in choices:
                out.append(f"{where}: the default is not one of the choices")
    return out


# ----------------------------------------------------------------------------- reading a record


def values(record: object, path: str) -> list:
    """Every value at a path: lists are passed through, and a name may itself contain dots."""
    if isinstance(record, list):
        return [v for item in record for v in values(item, path)]
    if not path:
        return [record]
    if not isinstance(record, dict):
        return []
    parts = path.split(".")
    return [
        v
        for n in range(1, len(parts) + 1)
        if (key := ".".join(parts[:n])) in record
        for v in values(record[key], ".".join(parts[n:]))
    ]


def _there(value: object) -> bool:
    return value is not None and value not in ("", [], {})


def _as_text(value: object) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value) if isinstance(value, (str, int, float)) else None


def holds(when: list[dict], fields: dict[str, dict], record: dict) -> bool:
    """Whether all of these conditions are met: an event's place in a group, a field's case.
    The reference for every other reader, as is `for_viewer`."""

    def one(c: dict) -> bool:
        found = [v for v in values(record, fields[c["field"]]["path"]) if _there(v)]
        texts = [t for v in found if (t := _as_text(v)) is not None]
        if "is" in c:
            return any(t in c["is"] for t in texts)
        if "is_not" in c:
            return not any(t in c["is_not"] for t in texts)
        if "contains" in c:
            return any(c["contains"] in t for t in texts)
        return bool(found)

    return all(one(c) for c in when)


def in_record(field: dict, fields: dict[str, dict], record: dict) -> dict:
    """A field as it is in this record. Of the cases that hold, the first that says a thing counts,
    except for who may see it: there one word for administrators is enough, in any order."""
    cases = [c for c in field.get("cases", []) if holds(c["when"], fields, record)]
    out = {k: v for k, v in field.items() if k != "cases"}
    for case in reversed(cases):
        out |= {k: v for k, v in case.items() if k != "when"}
    if any(c.get("seen_by") == "admin" for c in cases):
        out["seen_by"] = "admin"
    return out


def for_viewer(doc: dict, record: dict, platform: dict[str, str] | None = None) -> dict:
    """A record as the description lets a viewer read it. The platform's own rules come on top.

    `platform` has the fields the platform adds or needs in every event, by name, and who sees
    them. About those it decides alone: a description can neither hide nor open one.

    Every field has its own word, also one inside another; what nobody named follows the field it
    is in, and at the top it is for administrators."""
    fields = {f["id"]: f for f in doc["data"]["fields"]}
    platform = platform or {}
    words = {f["path"]: in_record(f, fields, record)["seen_by"] for f in fields.values()}

    def part(node: object, path: str, word: str) -> object:
        if isinstance(node, list):
            return [part(item, path, word) for item in node]
        inside = not path or any(p.startswith(f"{path}.") for p in words)
        if isinstance(node, dict) and (inside or word == "viewer"):
            out = {}
            for key, value in node.items():
                below = f"{path}.{key}" if path else key
                if not path and key in platform:
                    out[key] = value if platform[key] == "viewer" else WITHHELD
                    continue
                out[key] = part(value, below, words.get(below, word))
            return out
        return node if word == "viewer" else WITHHELD

    # Of a translated description nobody knows what it does not name: as before.
    return part(record, "", "viewer" if "translated_from" in doc else "admin")


# ----------------------------------------------------------------------------- translator


def _names(table: str) -> dict[str, tuple[str, str]]:
    """`name name ...: kind meaning` per line."""
    out = {}
    for line in table.strip().splitlines():
        names, what = line.split(":")
        out |= dict.fromkeys(names.split(), tuple(what.split()))
    return out


# What a field's name says about it. A name that can stand for two things gets the meaning that
# asks for less (a `query` is not looked up as a domain). A name that is missing here is text for
# administrators only, and `unknown` says so.
FIELDS = _names("""
    event eventid event_type origin: text event_name
    protocol proto connection.protocol: text protocol
    path url URL query called_number job_name node_ids: text object
    method sip_method operation function app_function: text operation
    status ipp_status item_status: text status
    category qtype edns_profile token_type channel: text category
    responseMetadata.generationSource response_msg.response.message.detection.name: text category
    username canonical_user requesting_user_name: text account
    command input: text command
    user_agent USERAGENT sip_user_agent headers.user-agent client version: text client_program
    application_uri: text client_program
    document_format: text file_type
    message line host memo calling_ae called_ae requested_protocols: text other
    document_sha256 shasum: checksum file_checksum
    canonical_fingerprint: fingerprint client_fingerprint
    password credentials.password: secret password
    credentials.username: text account
    rd tarpitted: flag other
    BYTES media_bytes resp_bytes: number bytes_out
    req_bytes: number bytes_in
    DURATION held_ms: number duration
    size lines items results_bad receiver_reports: number other
    headers cookies: raw headers
    request httpRequest post_data frame_hex: raw request
    httpResponse: raw response
    body_preview sip_message data.sdp data.publishmessage data.willmessage: raw message
    data src_data additional_data ftp file connection credentials: raw other
    response_msg.response.message.detection: raw other
""")
UNITS = {"DURATION": "seconds", "held_ms": "milliseconds", "size": "bytes"}
ENCODINGS = {"frame_hex": "hex"}
METHOD_PATHS = {"canonical_fingerprint": "canonical_fingerprint_kind"}
# Who may see a translated field is what the platform does today: everybody, except for secrets
# and these, and for a record that says a token was used.
ADMIN = {"cookies", "sip_message", "data.sdp", "data.publishmessage", "data.willmessage"}
FIRING = {"token_type", "channel", "memo", "src_data", "additional_data"}
# Parts of a list that version 1 names as one field.
PARTS = {"credentials": {"username": "user name", "password": "password"}}
# What a manifest lists as withheld, by the last part of its name. Anything else is raw.
SECRETS = {"password": "password"} | dict.fromkeys(
    ("authorization", "cookie", "cookies", "proxy-authorization", "x-api-key"), "access_key"
)
# `data` holds the bytes of any protocol, and for this one they are a message.
MESSAGE_PROTOCOLS = ["hl7"]
# The registered ports of protocols sensors speak, to tell which of its ports speaks which.
PORTS = {
    "tcp": {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 102: "s7comm", 110: "pop3", 143: "imap",
        389: "ldap", 445: "smb", 502: "modbus", 554: "rtsp", 1080: "socks5", 1433: "mssql",
        1723: "pptp", 1883: "mqtt", 2375: "docker", 2575: "hl7", 3306: "mysql", 5060: "sip",
        5432: "postgresql", 5555: "adb", 5900: "vnc", 6379: "redis", 9100: "printer",
        9200: "elasticsearch", 27017: "mongodb", 44818: "enip", 135: "msrpc",
    },
    "udp": {
        69: "tftp", 161: "snmp", 500: "ike", 623: "ipmi", 1900: "upnp", 5060: "sip",
        47808: "bacnet",
    },
}  # fmt: skip
# The same name as an answer's code in a column, and as the whole answer among the artefacts.
ARTEFACT_ONLY = {"event": ("raw", "other"), "response": ("raw", "response")}
ELSEWHERE = {"response": ("text", "status")}

ACTIONS = {
    value: action
    for action, names in {
        "connection": "connect NEW_CONNECTION associate handshake NEW",
        "end": "disconnect",
        "request": "ipp_request opcua_request query",
        "sign_in": "login auth_attempt login.failed login.success",
        "command": "command command.input",
        "read": "read discovery snapshot c_find",
        "write": "write_attempt",
        "upload": "c_store",
        "download": "file.download",
        "message": "mail-body",
    }.items()
    for value in names.split()
}
OUTCOMES = {"login.success": "succeeded", "login.failed": "failed"}
# The older version's own names for events, by the field that holds the sensor's.
TYPES = {
    "eventid": {"file.download": "session.file_download"},
    "origin": {"file.download": "download.complete.hash"},
}


def _listed(field: str | list[str]) -> list[str]:
    return [field] if isinstance(field, str) else field


def _id(words: str) -> str:
    """Lower case, everything else an underline, a letter first. Never changes: it is an id."""
    return re.sub(r"[^a-z0-9]+", "_", words.lower()).lstrip("_0123456789").rstrip("_")[:64]


def _matched(match: dict) -> str | None:
    """The field of an older condition."""
    of = next(iter(match.values()))
    return of["field"] if isinstance(of, dict) else of if isinstance(of, str) else None


def _paths(board: dict) -> dict[str, str]:
    """Every field the older description names, with the label it has there."""
    out: dict[str, str] = {}
    for row in (*board["columns"], *board["artefacts"], *board["tops"]):
        for path in _listed(row["field"]):
            out.setdefault(path, row.get("header") or row["label"])
    for m in board["measures"]:
        if path := _matched(m["match"]):
            out.setdefault(path, re.sub(r"[_.]+", " ", path).strip())
    return out


def unknown(addon: dict) -> list[str]:
    """The fields the translator can say nothing about."""
    return [p for p in _paths(addon.get("dashboard") or NOTHING) if p not in FIELDS | ELSEWHERE]


NOTHING: dict[str, list] = {"columns": [], "artefacts": [], "tops": [], "measures": []}


def _field(path: str, label: str, board: dict) -> dict:
    kind, meaning = FIELDS.get(path) or ELSEWHERE.get(path) or ("text", "other")
    named = [_matched(m["match"]) for m in board["measures"] if "eq" in m["match"]]
    shown = [p for key in ("columns", "tops") for row in board[key] for p in _listed(row["field"])]
    if path in ARTEFACT_ONLY and path not in (*named, *shown):
        kind, meaning = ARTEFACT_ONLY[path]
    if path == "message" and path in named:
        meaning = "event_name"
    if meaning == "account" and "nameLabel" in board:
        meaning, label = "claimed_name", board["nameLabel"]
    firing = {"token_type", "memo"} <= set(_paths(board))
    private = kind == "secret" or path in ADMIN or (firing and path in FIRING)
    field = {"id": _id(path), "path": path, "label": label, "kind": kind, "meaning": meaning}
    field["seen_by"] = "admin" if private or path not in FIELDS | ELSEWHERE else "viewer"
    if kind == "number":
        field["unit"] = UNITS.get(path, "bytes" if meaning.startswith("bytes") else "none")
        field["adds_up"] = True
    if path in ENCODINGS:
        field["encoding"] = ENCODINGS[path]
    if kind == "fingerprint":
        field["method_path"] = METHOD_PATHS[path]
    for row in board["artefacts"]:
        if "arrives_on" in row and path in _listed(row["field"]):
            field["arrives_on"] = row["arrives_on"]
    return field


def _withheld(path: str) -> dict:
    meaning = SECRETS.get(path.split(".")[-1].lower())
    return {
        "id": _id(path),
        "path": path,
        "label": re.sub(r"[_.]+", " ", path).strip(),
        "kind": "secret" if meaning else "raw",
        "meaning": meaning or "other",
        "seen_by": "admin",
    }


def _message_case(field: dict, doc: dict, ids: dict[str, str]) -> None:
    """Say of `data` in which records it is a message, and where that arrives."""
    spoken = [p for p in MESSAGE_PROTOCOLS if p in doc["protocols"]]
    if field["path"] == "data" and "proto" in ids and spoken:
        case = {"when": [{"field": ids["proto"], "is": spoken}], "meaning": "message"}
        case["seen_by"] = "admin"
        if on := [s["id"] for s in doc.get("services", []) if s.get("protocol") in spoken]:
            case["arrives_on"] = on
        field["cases"] = [case]


def _services(addon: dict, protocols: list[str]) -> list[dict]:
    out = []
    for p in addon["ports"]:
        if "public" not in p:
            continue
        service = {"id": f"{p['proto']}_{p['public']}", "transport": p["proto"]}
        service["port"] = p["public"]
        known = PORTS[p["proto"]].get(p["public"])
        if len(protocols) == 1:
            service["protocol"] = protocols[0]
        elif known in protocols:
            service["protocol"] = known
        out.append(service)
    return out


def _condition(match: dict, name: str, ids: dict[str, str]) -> dict:
    ((how, of),) = match.items()
    if how == "type_in":
        path = next((p for p in TYPES if p in ids), None)
        if path is None:
            raise Refused(f"{name}: type_in needs one of the fields {', '.join(TYPES)}")
        return {"field": ids[path], "is": [f"{name}.{TYPES[path].get(t, t)}" for t in of]}
    if how == "has":
        return {"field": ids[of], "present": True}
    field = ids[of["field"]]
    if how == "contains":
        return {"field": field, "contains": of["value"]}
    if how == "eq":
        return {"field": field, "is": of["values"]}
    return {"field": field, "is" if how == "equals" else "is_not": [_as_text(of["value"])]}


def _event(measure: dict, name: str, fields: dict[str, dict]) -> dict:
    match = measure["match"]
    ids = {path: f["id"] for path, f in fields.items()}
    event = {
        "id": _id(measure["label"]),
        "label": measure["label"],
        "when": [_condition(match, name, ids)],
        "by": "visitor",
        "action": "observation",
    }
    if "type_in" in match or "eq" in match:
        eq = match.get("eq")
        known = match.get("type_in") or (
            eq["values"] if fields[eq["field"]]["meaning"] == "event_name" else []
        )
        actions = {ACTIONS.get(v) for v in known}
        if len(actions) == 1 and (action := actions.pop()):
            event["action"] = action
        if len(known) == 1 and known[0] in OUTCOMES:
            event["outcome"] = OUTCOMES[known[0]]
    elif match.get("has") in PARTS:
        event["action"] = "sign_in"
    return event


def translate(addon: dict) -> dict:
    """An add-on's version 1 manifest as version 2. Nothing but the manifest decides."""
    name, board = addon["name"], addon.get("dashboard")
    doc = {
        "apiVersion": VERSION,
        "name": name,
        "kind": "sensor",
        "title": board["kind"] if board else name,
        "summary": board["what"] if board else _first_sentence(addon["description"]),
        "translated_from": addon["apiVersion"],
        "protocols": board["protocols"] if board else [],
    }
    if services := _services(addon, doc["protocols"]):
        doc["services"] = services
    ingest = addon["ingest"]
    if ingest["read_from"] == "none":
        return doc | {"records_nothing": True}
    recorded_as = (ingest.get("persona") or {}).get("sensor") or name
    if recorded_as != name:
        return doc | {"recorded_as": recorded_as}
    if board is None:
        raise Refused(f"{name}: neither a dashboard section nor a description of its own")

    fields = {path: _field(path, label, board) for path, label in _paths(board).items()}
    ids = {path: f["id"] for path, f in fields.items()}

    def columns(rows: list[dict]) -> list[dict]:
        return [
            {
                "of": [ids[p] for p in _listed(r["field"])],
                "label": r.get("header") or r["label"],
            }
            for r in rows
        ]

    events = [_event(m, name, fields) for m in board["measures"]]
    views = [{"place": "list", "show": "table", "columns": columns(board["columns"])}]
    if events:
        counted = [e["id"] for e in events]
        views.append({"place": "overview", "show": "figures", "events": counted})
    views += [{"place": "overview", "show": "top", "columns": [c]} for c in columns(board["tops"])]
    if board["artefacts"]:
        views.append({"place": "event", "show": "raw", "columns": columns(board["artefacts"])})
    for path in PARTS.keys() & fields.keys():
        for part, label in PARTS[path].items():
            fields[f"{path}.{part}"] = _field(f"{path}.{part}", label, board)
    for field in fields.values():
        _message_case(field, doc, ids)
    for path in addon.get("withheld", []):
        if path in fields:
            raise Refused(f"{name}: withheld: {path} stands in the dashboard section as well")
        fields[path] = _withheld(path)
    doc["data"] = {"fields": list(fields.values()), "events": events, "views": views}
    return doc


def _first_sentence(description: str) -> str:
    return re.split(r"(?<=\.)\s", " ".join(description.split()), maxsplit=1)[0]


# ----------------------------------------------------------------------------- and back


def dashboard(doc: dict) -> dict | None:
    """The `dashboard` section of version 1 out of a version 2 description, for the readers that
    are not changed yet. A group with more than one condition has no older form and is left out."""
    data = doc.get("data")
    if data is None:
        return None
    fields = {f["id"]: f for f in data["fields"]}
    events = {e["id"]: e for e in data["events"]}

    def rows(place: str, show: str, label: str) -> list[dict]:
        out = []
        for c in (
            c
            for v in data["views"]
            if (v["place"], v["show"]) == (place, show)
            for c in v.get("columns", [])
        ):
            paths = [fields[x]["path"] for x in c["of"]]
            row = {label: c["label"], "field": paths if len(paths) > 1 else paths[0]}
            # Only where every field says it: what one leaves open can arrive anywhere.
            on = [fields[x].get("arrives_on") for x in c["of"]]
            if show == "raw" and all(on):
                row["arrives_on"] = sorted({s for named in on for s in named})
            out.append(row)
        return out[:16]  # what those readers take

    def older(c: dict) -> dict:
        path = fields[c["field"]]["path"]
        if "is" in c:
            return {"eq": {"field": path, "values": c["is"]}}
        if "contains" in c:
            return {"contains": {"field": path, "value": c["contains"]}}
        if "is_not" in c:
            return {"not_equals": {"field": path, "value": c["is_not"][0]}}
        return {"has": path}

    counted = [
        events[x]
        for v in data["views"]
        if (v["place"], v["show"]) == ("overview", "figures")
        for x in v.get("events", [])
    ]
    named = [f["label"] for f in data["fields"] if f["meaning"] == "claimed_name"]
    return {
        "kind": doc["title"],
        "what": doc["summary"],
        **({"nameLabel": named[0]} if named else {}),
        "protocols": doc.get("protocols", []),
        "columns": rows("list", "table", "header"),
        "artefacts": rows("event", "raw", "label"),
        "tops": rows("overview", "top", "label"),
        "measures": [
            {"label": e["label"], "match": older(e["when"][0])}
            for e in counted
            if len(e["when"]) == 1 and len(e["when"][0].get("is_not", [0])) == 1
        ],
    }
