#!/usr/bin/env python3
"""Tests for version 2 of an add-on's description: the schema, the examples in schema/cases
that every reader has to agree on, and the translation of every committed add-on."""

from __future__ import annotations

import copy
import json
import re
import sys
import unittest
import unittest.mock
from pathlib import Path

import jsonschema

sys.path[:0] = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parent)]
import addon_v2  # noqa: E402
from test_addons import EXAMPLE, ROOT, Scratch, addon, edit, platform, run  # noqa: E402

CASES = ROOT / "schema" / "cases"
ADDONS = addon.load(addon.Tree(ROOT))
TEMPLATE = addon.load_yaml(addon.TEMPLATE.read_text().replace("__NAME__", "from-template"))
TEMPLATE["ports"][0]["public"] = 4000  # 0 there, for its author to fill in


def case(name: str):
    return json.loads((CASES / name).read_text(encoding="utf-8"))


def at(doc: dict, pointer: str):
    """The container and the key a JSON pointer names."""
    *way, last = pointer.split("/")[1:]
    for step in way:
        doc = doc[int(step)] if isinstance(doc, list) else doc[step]
    return doc, int(last) if isinstance(doc, list) else last


def verdict(raw: bytes) -> list[str]:
    try:
        return addon_v2.problems(addon_v2.read(raw))
    except addon_v2.Refused as e:
        return [str(e)]


def golden(a: dict) -> list[dict]:
    f = ROOT / a["_dir"] / "golden" / "expected.ndjson"
    lines = f.read_text(encoding="utf-8").splitlines() if f.is_file() else []
    return [(d := json.loads(x)).get("honeypot", d) for x in lines]


class Schema(unittest.TestCase):
    """What strangers may write has an end everywhere."""

    def setUp(self):
        self.schema = json.loads(addon_v2.SCHEMA.read_text(encoding="utf-8"))

    def test_is_a_schema(self):
        jsonschema.Draft202012Validator.check_schema(self.schema)

    def declared(self, node=None, where="#"):
        """Every place that declares a value's type, conditions left out."""
        node = self.schema if node is None else node
        if isinstance(node, list):
            for n, x in enumerate(node):
                yield from self.declared(x, f"{where}/{n}")
        elif isinstance(node, dict):
            if "type" in node and not isinstance(node["type"], dict):
                yield where, node
            for k, v in node.items():
                if k not in ("if", "then", "else", "not", "oneOf"):
                    yield from self.declared(v, f"{where}/{k}")

    def test_everything_is_closed_and_limited(self):
        seen = 0
        for where, node in self.declared():
            kinds = node["type"] if isinstance(node["type"], list) else [node["type"]]
            with self.subTest(where):
                seen += 1
                if "object" in kinds:
                    self.assertIs(node.get("additionalProperties"), False)
                if "array" in kinds:
                    self.assertIn("maxItems", node)
                    self.assertIn("items", node)
                if "string" in kinds:
                    self.assertIn("maxLength", node)
                if "integer" in kinds:
                    self.assertLessEqual({"minimum", "maximum"}, set(node))
                self.assertNotIn("number", kinds)
        self.assertGreater(seen, 30)

    def test_every_value_has_a_type(self):
        def bare(node, where):
            for name, x in (node.get("properties") or {}).items():
                says = {"type", "$ref", "enum", "const"}
                self.assertTrue(says & set(x), f"{where}/{name} takes anything")
                bare(x, f"{where}/{name}")
            if isinstance(node.get("items"), dict):
                self.assertTrue({"type", "$ref", "enum"} & set(node["items"]), where)
                bare(node["items"], f"{where}/items")

        bare(self.schema, "#")
        for name, x in self.schema["$defs"].items():
            bare(x, name)

    def test_refers_to_nothing_outside(self):
        found = re.findall(r'"\$ref": ?"([^"]+)"', json.dumps(self.schema))
        self.assertTrue(found)
        for ref in found:
            self.assertRegex(ref, r"^#/\$defs/[A-Za-z]+$")

    def test_patterns_mean_the_same_in_every_language(self):
        """No look-around, no references back, no classes or escapes that differ."""
        patterns = re.findall(r'"pattern": ("(?:[^"\\]|\\.)*")', json.dumps(self.schema))
        self.assertGreater(len(patterns), 8)
        for p in map(json.loads, patterns):
            with self.subTest(p):
                self.assertNotRegex(p, r"\(\?|\\[1-9dDsSwWbBuUpP]")
                if p != "://" and not p.startswith("("):
                    self.assertTrue(p.startswith("^") and p.endswith("$"), p)

    def test_every_kind_and_view_is_explained(self):
        text = (ROOT / "docs/addons/DESCRIPTION.md").read_text(encoding="utf-8")
        defs = self.schema["$defs"]
        for kind in defs["field"]["properties"]["kind"]["enum"]:
            self.assertIn(f"| `{kind}` |", text)
        for show in defs["view"]["properties"]["show"]["enum"]:
            self.assertIn(f"`{show}`:", text)


class Examples(unittest.TestCase):
    """schema/cases: what readers in other languages run as well."""

    def test_accepted(self):
        said = case("description-accepted.json")
        files = {f.name: f for f in (CASES / "description").glob("*.json")}
        self.assertEqual(set(files), set(said["digests"]))
        for name, f in files.items():
            with self.subTest(name):
                self.assertEqual(verdict(f.read_bytes()), [])
                doc = addon_v2.read(f.read_bytes())
                self.assertEqual(addon_v2.digest(doc), said["digests"][name])
                if name in said["canonical"]:
                    self.assertEqual(addon_v2.canonical(doc).decode(), said["canonical"][name])

    def test_the_order_of_keys_changes_nothing_else_does(self):
        one, other = (
            (CASES / "description" / f"meter{x}.json").read_bytes() for x in ("", "-reordered")
        )
        self.assertNotEqual(one, other)
        said = case("description-accepted.json")["digests"]
        self.assertEqual(said["meter.json"], said["meter-reordered.json"])
        doc = addon_v2.read(one)
        doc["data"]["views"].reverse()  # the order of a list is a statement
        self.assertNotEqual(addon_v2.digest(doc), said["meter.json"])

    def test_refused(self):
        cases = case("description-refused.json")
        self.assertEqual(len({c["why"] for c in cases}), len(cases))
        for c in cases:
            with self.subTest(c["why"]):
                if "raw" in c:
                    raw = c["raw"].encode()
                else:
                    doc = copy.deepcopy(case(f"description/{c['of']}"))
                    for pointer, value in c.get("set", {}).items():
                        box, key = at(doc, pointer)
                        box[key] = value
                    for pointer in c.get("remove", []):
                        box, key = at(doc, pointer)
                        del box[key]
                    raw = json.dumps(doc).encode()
                found = verdict(raw)
                self.assertTrue(found, "accepted")
                self.assertIn(c["says"], "\n".join(found))

    def test_refused_by_size(self):
        small = (CASES / "description" / "smallest.json").read_bytes()
        room = addon_v2.MAX_BYTES - len(small)
        self.assertEqual(verdict(small + b" " * room), [])
        self.assertIn("larger than", verdict(small + b" " * (room + 1))[0])
        self.assertEqual(verdict(b"\xff{}"), ["not UTF-8"])
        deep = b'{"apiVersion":"apiary.addon/v2","a":' + b"[" * 30_000 + b"]" * 30_000 + b"}"
        self.assertIn("nested deeper", verdict(deep)[0])
        self.assertIn("a number outside", verdict(b'{"a":' + b"9" * 60_000 + b"}")[0])

    def test_groups(self):
        said = case("description-groups.json")
        data = case(f"description/{said['of']}")["data"]
        fields = {f["id"]: f for f in data["fields"]}
        for c in said["records"]:
            with self.subTest(c["why"]):
                found = [
                    e["id"]
                    for e in data["events"]
                    if addon_v2.holds(e["when"], fields, c["record"])
                ]
                self.assertEqual(found, c["groups"])

    def test_what_a_viewer_reads(self):
        said = case("description-viewer.json")
        self.assertEqual(said["withheld"], addon_v2.WITHHELD)
        for c in said["records"]:
            with self.subTest(c["why"]):
                doc = case(f"description/{c['of']}")
                self.assertEqual(
                    addon_v2.for_viewer(doc, c["record"], c.get("platform")), c["viewer"]
                )

    def test_cases(self):
        said = case("description-cases.json")
        fields = {f["id"]: f for f in case(f"description/{said['of']}")["data"]["fields"]}
        for c in said["fields"]:
            with self.subTest(c["why"]):
                found = addon_v2.in_record(fields[c["field"]], fields, c["record"])
                known = ("meaning", "seen_by", "encoding", "arrives_on")
                self.assertEqual({k: v for k, v in found.items() if k in known}, c["is"])

    def test_paths(self):
        for c in case("description-paths.json"):
            with self.subTest(c["why"]):
                self.assertEqual(addon_v2.values(c["record"], c["path"]), c["values"])


def older(match: dict, name: str, record: dict) -> bool:
    """A version 1 condition, as its schema describes it."""
    ((how, of),) = match.items()
    if how == "type_in":
        said = record.get("eventid") or record.get("origin") or ""
        return said in [f"{name}.{t}" for t in of]
    path = of if isinstance(of, str) else of["field"]
    found = [v for v in addon_v2.values(record, path) if v not in (None, "", [], {})]
    if how == "has":
        return bool(found)
    if how == "contains":
        return any(of["value"] in str(v) for v in found)
    if how == "eq":
        return any(str(v) in of["values"] for v in found)
    same = any(type(v) is type(of["value"]) and v == of["value"] for v in found)
    return same if how == "equals" else not same


def plain(board: dict, name: str) -> dict:
    """A version 1 section without what version 2 leaves out on purpose: a column's typeface and
    colour, where it is reached, and the four spellings of 'is one of these'."""
    out = copy.deepcopy(board)
    out.pop("ingress")
    for c in out["columns"]:
        c.pop("mono", None)
        c.pop("badge", None)
    for row in (*out["columns"], *out["artefacts"], *out["tops"]):
        if isinstance(row["field"], list) and len(row["field"]) == 1:
            row["field"] = row["field"][0]
    for m in out["measures"]:
        ((how, of),) = m["match"].items()
        if how == "equals":
            text = str(of["value"]).lower() if isinstance(of["value"], bool) else str(of["value"])
            m["match"] = {"eq": {"field": of["field"], "values": [text]}}
        if how == "type_in":
            m["match"] = {"type_in": name}
    return out


class Translation(unittest.TestCase):
    """Every add-on of today, without a change by hand."""

    def test_every_addon_translates(self):
        self.assertGreaterEqual(len(ADDONS), 34)
        for a in (*ADDONS, TEMPLATE):
            with self.subTest(a["name"]):
                doc = addon_v2.translate(addon.public(a))
                self.assertEqual(verdict(addon_v2.text(doc).encode()), [])
                self.assertEqual(addon_v2.unknown(a), [])
                self.assertEqual(doc["translated_from"], a["apiVersion"])

    def test_nothing_is_lost(self):
        """Today's section comes back out of the translation alone."""
        for a in ADDONS:
            with self.subTest(a["name"]):
                doc = addon_v2.translate(addon.public(a))
                back = addon_v2.dashboard(json.loads(addon_v2.text(doc)))
                if "dashboard" not in a:
                    self.assertIsNone(back)
                    continue
                said = plain(a["dashboard"], a["name"])
                for m, n in zip(back["measures"], said["measures"], strict=True):
                    if "type_in" in n["match"]:
                        self.assertIn(m["match"]["eq"]["field"], ("eventid", "origin"))
                        m["match"] = n["match"]
                self.assertEqual(back, said)

    def test_groups_are_the_same_events(self):
        """On every recorded event of the golden tests."""
        compared = hit = 0
        for a in ADDONS:
            if "dashboard" not in a:
                continue
            data = addon_v2.translate(addon.public(a))["data"]
            fields = {f["id"]: f for f in data["fields"]}
            measures = a["dashboard"]["measures"]
            for record in golden(a):
                for event, m in zip(data["events"], measures, strict=True):
                    if "file.download" in m["match"].get("type_in", []):
                        continue  # its older meaning is not written down: next test
                    now = addon_v2.holds(event["when"], fields, record)
                    with self.subTest(addon=a["name"], group=event["id"]):
                        self.assertEqual(now, older(m["match"], a["name"], record))
                    compared += 1
                    hit += now
        self.assertGreater(compared, 300)
        self.assertGreater(hit, 50)

    def test_downloads(self):
        """What the translator takes for the older `file.download`, which nothing evaluates."""
        for name, path, said in (
            ("cowrie", "eventid", "cowrie.session.file_download"),
            ("dionaea", "origin", "dionaea.download.complete.hash"),
        ):
            a = next(x for x in ADDONS if x["name"] == name)
            data = addon_v2.translate(addon.public(a))["data"]
            (event,) = (e for e in data["events"] if e["action"] == "download")
            self.assertEqual(event["when"], [{"field": path, "is": [said]}])
            fields = {f["id"]: f for f in data["fields"]}
            found = [r for r in golden(a) if addon_v2.holds(event["when"], fields, r)]
            self.assertTrue(found, name)
            for record in found:
                self.assertTrue(record.get("canonical_shasum") or record.get("shasum"), name)

    def test_kinds_fit_what_was_recorded(self):
        takes = {
            "number": (int, float),
            "flag": bool,
            "text": (str, int),
            "checksum": str,
            "fingerprint": str,
        }
        checked = 0
        for a in ADDONS:
            data = addon_v2.translate(addon.public(a)).get("data", {"fields": []})
            for f in data["fields"]:
                for record in golden(a):
                    for v in addon_v2.values(record, f["path"]):
                        if f["kind"] not in takes or v in (None, ""):
                            continue
                        with self.subTest(addon=a["name"], field=f["id"]):
                            self.assertIsInstance(v, takes[f["kind"]])
                            self.assertEqual(isinstance(v, bool), f["kind"] == "flag")
                        checked += 1
        self.assertGreater(checked, 300)

    def test_a_name_decides_and_not_the_addon(self):
        """The same manifest under another name translates to the same data."""
        for a in ADDONS:
            other = copy.deepcopy(addon.public(a)) | {"name": "somebody-else"}
            if (persona := other["ingest"].get("persona") or {}).get("sensor") == a["name"]:
                persona["sensor"] = "somebody-else"
            doc, renamed = addon_v2.translate(addon.public(a)), addon_v2.translate(other)
            said = json.dumps(renamed.get("data")).replace('"somebody-else.', f'"{a["name"]}.')
            self.assertEqual(json.loads(said), doc.get("data"), a["name"])

    def test_what_the_translation_withholds(self):
        """Every field that is not for viewers, or not always. A new one here is a decision."""
        withheld, cases = set(), set()
        for a in ADDONS:
            data = addon_v2.translate(addon.public(a)).get("data", {"fields": []})
            for f in data["fields"]:
                if f["seen_by"] == "admin":
                    withheld.add((a["name"], f["path"]))
                cases |= {(a["name"], f["path"], c["seen_by"]) for c in f.get("cases", [])}
        firing = ("token_type", "channel", "memo", "src_data", "additional_data")
        self.assertEqual(
            withheld,
            {
                ("cowrie", "password"),
                ("multipot", "password"),
                ("dionaea", "credentials.password"),
                *(("dionaea", f"data.{x}") for x in ("sdp", "publishmessage", "willmessage")),
                ("sentrypeer", "sip_message"),
                ("tanner", "cookies"),
                *(("canarytokens", x) for x in firing),
                *((a["name"], x) for a in ADDONS for x in a.get("withheld", [])),
            },
        )
        self.assertEqual(cases, {("multipot", "data", "admin")})

    def test_every_recorded_secret_is_named(self):
        """Without help from any rule about names, nothing that looks like a secret is left."""
        secret = re.compile(
            r"(^|[._-])(password|passwd|cookies?|authorization|token|payload|secret|api-key)$", re.I
        )

        def left(node, path=""):
            if isinstance(node, list):
                for x in node:
                    yield from left(x, path)
            elif isinstance(node, dict):
                for k, x in node.items():
                    yield from left(x, f"{path}.{k}" if path else k)
            elif isinstance(node, str) and node not in ("", addon_v2.WITHHELD):
                if secret.search(path):
                    yield path

        withheld = set()
        for a in ADDONS:
            doc = addon_v2.translate(addon.public(a))
            if "data" not in doc:
                continue
            for record in golden(a):
                read = addon_v2.for_viewer(doc, record)
                self.assertEqual(list(left(read)), [], a["name"])
                withheld |= {(a["name"], p) for p in set(left(record)) - set(left(read))}
        self.assertGreaterEqual(len({name for name, _ in withheld}), 9)  # the samples have one

    def test_a_description_by_hand_has_no_say_about_the_platforms_fields(self):
        doc = case("description/meter.json")
        platform = {"sensor": "viewer", "canonical_pass": "admin", "canonical_user": "viewer"}
        record = {"sensor": "x", "canonical_pass": "1", "canonical_user": "ada", "door": "open"}
        for word in ("viewer", "admin"):
            doc["data"]["fields"] = [
                {"id": f"f{n}", "path": p, "label": p, "kind": "text", "meaning": "other",
                 "seen_by": word}
                for n, p in enumerate(platform)
            ]  # fmt: skip
            read = addon_v2.for_viewer(doc, record, platform)
            self.assertEqual(
                read, record | {"canonical_pass": addon_v2.WITHHELD, "door": addon_v2.WITHHELD}
            )

    def test_withheld_twice_is_refused(self):
        a = self.board() | {"withheld": ["line"]}
        with self.assertRaisesRegex(addon_v2.Refused, "line stands in the dashboard section"):
            addon_v2.translate(a)

    def viewer(self, name: str, record: dict) -> dict:
        a = next(x for x in ADDONS if x["name"] == name)
        return addon_v2.for_viewer(addon_v2.translate(addon.public(a)), record)

    def test_a_viewer_reads_who_tried_to_sign_in_and_not_with_what(self):
        tried = [{"username": "ada", "password": "12345"}]
        self.assertEqual(
            self.viewer("dionaea", {"credentials": tried, "dst_port": 21}),
            {
                "credentials": [{"username": "ada", "password": addon_v2.WITHHELD}],
                "dst_port": 21,  # not described: a translation leaves it as it is today
            },
        )
        (record,) = (r for r in golden(next(a for a in ADDONS if a["name"] == "dionaea"))
                     if "credentials" in r)  # fmt: skip
        read = self.viewer("dionaea", record)
        for now, before in zip(read["credentials"], record["credentials"], strict=True):
            self.assertEqual(now, before | {"password": addon_v2.WITHHELD})

    def test_a_viewer_reads_a_mail(self):
        mail = {"event": "mail-body", "body_preview": "See you at noon"}
        self.assertEqual(self.viewer("mailoney", mail), mail)

    def test_the_same_field_is_a_message_in_one_protocol_only(self):
        for proto, seen in (("redis", "PING"), ("hl7", addon_v2.WITHHELD)):
            read = self.viewer("multipot", {"proto": proto, "data": "PING"})
            self.assertEqual(read, {"proto": proto, "data": seen})

    def test_a_sensor_with_many_services_says_where_its_messages_arrive(self):
        a = next(x for x in ADDONS if x["name"] == "dionaea")
        sip, mqtt = ["tcp_5060", "udp_5060"], ["tcp_1883"]
        on = {"data.sdp": sip, "data.publishmessage": mqtt, "data.willmessage": mqtt}
        doc = addon_v2.translate(addon.public(a))
        said = {f["path"]: f for f in doc["data"]["fields"] if "arrives_on" in f}
        self.assertEqual({path: f["arrives_on"] for path, f in said.items()}, on)
        self.assertEqual(
            {(f["meaning"], f["seen_by"]) for f in said.values()}, {("message", "admin")}
        )
        # The platform's catalogue says it as well, also out of version 2.
        for board in (addon.catalog_entry(a, ADDONS), addon_v2.dashboard(doc)):
            self.assertEqual([r.get("arrives_on") for r in board["artefacts"]], [None, sip, mqtt])
        call = {
            "data": {"method": "INVITE", "sdp": {"o": {"username": "ada"}, "m": [{"port": 5004}]}}
        }
        self.assertEqual(
            self.viewer("dionaea", call), {"data": {"method": "INVITE", "sdp": addon_v2.WITHHELD}}
        )
        sent = {"publishtopic": "garage/door", "publishmessage": "open", "willmessage": "gone"}
        self.assertEqual(
            self.viewer("dionaea", {"data": sent}),
            {"data": sent | dict.fromkeys(("publishmessage", "willmessage"), addon_v2.WITHHELD)},
        )

    def test_a_port_the_sensor_does_not_have_is_refused(self):
        rows = [{"label": "door", "field": "message", "arrives_on": ["tcp_1"]}]
        found = verdict(addon_v2.text(addon_v2.translate(self.board(artefacts=rows))).encode())
        self.assertTrue(any("tcp_1" in line for line in found), found)

    def test_ports_are_the_public_ones(self):
        for a in ADDONS:
            doc = addon_v2.translate(addon.public(a))
            said = [(s["transport"], s["port"]) for s in doc.get("services", [])]
            self.assertEqual(said, [(p["proto"], p["public"]) for p in addon.public_ports(a)])
            protocols = doc["protocols"]
            if len(protocols) == 1:
                for s in doc.get("services", []):
                    self.assertEqual(s["protocol"], protocols[0])

    def board(self, **more) -> dict:
        a = copy.deepcopy(addon.public(next(x for x in ADDONS if x["name"] == EXAMPLE)))
        a["dashboard"] |= more
        return a

    def test_an_unknown_field_is_for_administrators(self):
        a = self.board(artefacts=[{"label": "door", "field": "garage.Door"}])
        self.assertEqual(addon_v2.unknown(a), ["garage.Door"])
        (f,) = (f for f in addon_v2.translate(a)["data"]["fields"] if f["path"] == "garage.Door")
        self.assertEqual(
            f,
            {
                "id": "garage_door",
                "path": "garage.Door",
                "label": "door",
                "kind": "text",
                "meaning": "other",
                "seen_by": "admin",
            },
        )

    def test_validate_checks_what_the_translator_writes(self):
        """In any repository, not only by the tests of this one."""
        rows = [{"label": x, "field": x} for x in ("x-door", "x.door")]
        a = self.board(artefacts=rows) | {"_file": "addon.yaml", "_dir": ""}
        with (
            unittest.mock.patch.object(addon, "load", lambda *_: [a]),
            unittest.mock.patch.object(addon, "uniqueness_problems", lambda *_: []),
        ):
            found = addon.validate(addon.Tree(ROOT))
        self.assertEqual(found, [f"{EXAMPLE}: description.json: fields: id x_door twice"])

    def test_two_names_for_one_id_are_refused(self):
        rows = [{"label": x, "field": x} for x in ("x-door", "x.door")]
        found = verdict(addon_v2.text(addon_v2.translate(self.board(artefacts=rows))).encode())
        self.assertIn("fields: id x_door twice", found)

    def test_an_older_type_without_its_field_is_refused(self):
        a = self.board(measures=[{"label": "logins", "match": {"type_in": ["login.failed"]}}])
        with self.assertRaisesRegex(addon_v2.Refused, "type_in needs one of the fields"):
            addon_v2.translate(a)


class Files(Scratch):
    """description.json next to a manifest: rendered, or written by a person."""

    PATH = f"addons/{EXAMPLE}/description.json"

    def own(self, change=None) -> dict:
        """Turn the example into an add-on whose description a person wrote."""
        doc = json.loads((self.root / self.PATH).read_text(encoding="utf-8"))
        del doc["translated_from"]
        doc["data"]["fields"] += [
            {"id": "time", "path": "timestamp", "label": "time", "kind": "time",
             "meaning": "event_time", "seen_by": "viewer"},
            {"id": "src_ip", "path": "src_ip", "label": "visitor", "kind": "address",
             "meaning": "source_address", "seen_by": "viewer"},
        ]  # fmt: skip
        if change:
            change(doc)
        (self.root / self.PATH).write_text(addon_v2.text(doc), encoding="utf-8")
        edit(
            self.root,
            f"addons/{EXAMPLE}/addon.yaml",
            lambda t: re.sub(
                r"^dashboard:\n(?:[ #].*\n|\n)*", "ingress: [portbridge]\n", t, flags=re.M
            ),
        )
        return doc

    def test_a_changed_translation_is_reported(self):
        edit(self.root, self.PATH, lambda t: t.replace('"seen_by": "viewer"', '"seen_by": "admin"'))
        rc, out, _ = run(self.root, "render", "--check")
        self.assertEqual(rc, 1)
        self.assertIn(self.PATH, out)

    def test_a_missing_translation_is_reported_and_written(self):
        before = (self.root / self.PATH).read_bytes()
        (self.root / self.PATH).unlink()
        self.assertEqual(run(self.root, "render", "--check")[0], 1)
        self.assertEqual(run(self.root, "render")[0], 0)
        self.assertEqual((self.root / self.PATH).read_bytes(), before)

    def test_written_by_a_person(self):
        """Described once, in version 2: the older section and the platform file come from it."""
        generated = f"addons/{EXAMPLE}/generated/platform.json"
        before = json.loads((self.root / generated).read_text(encoding="utf-8"))
        self.own()
        mine = (self.root / self.PATH).read_bytes()
        rc, _, err = run(self.root, "validate", EXAMPLE)
        self.assertEqual((rc, err), (0, ""))
        rc, _, err = run(self.root, "render")
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual((self.root / self.PATH).read_bytes(), mine, "render wrote over it")
        after = json.loads((self.root / generated).read_text(encoding="utf-8"))
        for row in before["sensors"]:
            for c in row["columns"]:
                c.pop("mono", None)
        self.assertEqual(after, before)

    def refused(self, says: str) -> None:
        for cmd in (("validate", EXAMPLE), ("render", "--check")):
            rc, _, err = run(self.root, *cmd)
            self.assertEqual(rc, 1)
            self.assertIn(says, err)

    def test_a_wrong_one_is_refused(self):
        self.own(lambda d: d["data"]["fields"][0].pop("seen_by"))
        self.refused("'seen_by' is a required property")

    def test_somebody_elses_is_refused(self):
        self.own(lambda d: d.update(name="other-banner"))
        self.refused("other-banner is described next to example-banner")

    def test_two_descriptions_are_refused(self):
        manifest = self.root / f"addons/{EXAMPLE}/addon.yaml"
        before = manifest.read_text(encoding="utf-8")
        self.own()
        manifest.write_text(before, encoding="utf-8")
        self.refused("keep one of the two")

    def rejected(self, says: str) -> None:
        rc, _, err = run(self.root, "validate", EXAMPLE)
        self.assertEqual(rc, 1)
        self.assertIn(says, err)

    def test_it_has_to_say_how_it_is_reached(self):
        self.own()
        edit(
            self.root,
            f"addons/{EXAMPLE}/addon.yaml",
            lambda t: t.replace("ingress: [portbridge]\n", ""),
        )
        self.rejected("ingress is missing")

    def test_it_names_itself_what_is_withheld(self):
        self.own()
        path = f"addons/{EXAMPLE}/addon.yaml"
        edit(self.root, path, lambda t: t.replace("ingress: [", "withheld: [door]\ningress: ["))
        self.rejected("withheld: description.json was written by hand")

    def test_it_has_to_agree_with_the_manifest(self):
        def nothing(d):
            del d["data"]
            d["records_nothing"] = True

        self.own(nothing)
        self.rejected("records_nothing and ingest.read_from none go together")

    def test_it_has_to_name_every_port(self):
        self.own(lambda d: d.pop("services"))
        self.rejected("services has to name tcp 8023, as in ports")

    def test_it_cannot_name_another_port(self):
        self.own(lambda d: d["services"].append({"id": "x", "transport": "udp", "port": 8023}))
        self.rejected("service udp 8023 is none of its public ports")

    def test_a_setting_has_to_be_one_of_the_stack(self):
        setting = {
            "id": "door", "label": "Door", "effect": "Opens it.", "kind": "flag",
            "sets": "DOOR_OPEN", "default": False,
        }  # fmt: skip
        self.own(lambda d: d.update(settings=[setting]))
        self.rejected("setting door: the stack does not set DOOR_OPEN")

    def test_an_unknown_field_is_named(self):
        edit(
            self.root,
            f"addons/{EXAMPLE}/addon.yaml",
            lambda t: t.replace("field: line", "field: door"),
        )
        rc, out, _ = run(self.root, "validate", EXAMPLE)
        self.assertEqual(rc, 0)
        self.assertIn("nothing is known about door", out)


class Sections(unittest.TestCase):
    """schema/platform-sections.schema.json and its examples."""

    def test_the_committed_file(self):
        self.assertEqual(addon.section_problems(platform(ROOT)), [])

    def test_examples(self):
        base = case("sections/platform.json")
        self.assertEqual(addon.section_problems(base), [])
        for c in case("sections/changes.json"):
            with self.subTest(c["why"]):
                doc = copy.deepcopy(base)
                for pointer, value in c.get("set", {}).items():
                    box, key = at(doc, pointer)
                    box[key] = value
                for pointer in c.get("remove", []):
                    box, key = at(doc, pointer)
                    del box[key]
                found = addon.section_problems(doc)
                if c["says"] is None:
                    self.assertEqual(found, [])
                else:
                    self.assertIn(c["says"], "\n".join(found))


if __name__ == "__main__":
    unittest.main()
