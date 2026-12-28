"""The comparison by meaning (tools/golden/golden.py compare): a change that keeps the
counts but loses a join, a source or an instant fails; an added field does not."""

from __future__ import annotations

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("golden", ROOT / "tools/golden/golden.py")
assert SPEC and SPEC.loader
golden = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(golden)

FIXTURE = ROOT / "addons/cowrie/golden"
MEANING = json.loads((FIXTURE.parent / "golden-meaning.json").read_text())
DOCS = [json.loads(x) for x in (FIXTURE / "expected.ndjson").read_text().splitlines()]
WORK = ROOT / ".golden-work"
WORK.mkdir(exist_ok=True)


def changed(edit) -> list[str]:
    candidate = copy.deepcopy(DOCS)
    edit(candidate)
    return golden.findings(MEANING, DOCS, candidate)[0]


def first(docs, eventid):
    return next(d for d in docs if d["honeypot"]["eventid"] == eventid)


class MeaningTest(unittest.TestCase):
    def test_the_same_documents_in_another_key_order_pass(self):
        reordered = [dict(reversed(list(d.items()))) for d in DOCS]
        self.assertEqual(golden.findings(MEANING, DOCS, reordered), ([], []))

    def test_a_new_field_passes_and_is_reported(self):
        candidate = copy.deepcopy(DOCS)
        candidate[0]["honeypot"]["new_thing"] = 1
        failures, notes = golden.findings(MEANING, DOCS, candidate)
        self.assertEqual(failures, [])
        self.assertEqual(notes, ["event 0 cowrie.telnet.option: honeypot.new_thing added"])

    def test_a_dropped_join_key(self):
        def edit(docs):
            del first(docs, "cowrie.login.success")["honeypot"]["session"]

        self.assertEqual(changed(edit), ["event 13 cowrie.login.success: honeypot.session missing"])

    def test_a_source_replaced_by_the_relay(self):
        def edit(docs):
            first(docs, "cowrie.login.success")["source"]["ip"] = "10.8.0.1"

        self.assertEqual(changed(edit), ["event 13 cowrie.login.success: source.ip changed"])

    def test_a_shifted_time(self):
        def edit(docs):
            first(docs, "cowrie.session.closed")["honeypot"]["timestamp"] = (
                "2026-12-21T21:54:59.531090Z"
            )

        self.assertEqual(len(changed(edit)), 1)
        self.assertTrue(changed(edit)[0].endswith("honeypot.timestamp time changed"))

    def test_the_same_instant_written_differently_passes(self):
        def edit(docs):
            d = first(docs, "cowrie.session.closed")["honeypot"]
            d["timestamp"] = d["timestamp"].replace("Z", "+00:00")

        self.assertEqual(changed(edit), [])

    def test_a_swapped_session_reference_with_the_same_counts(self):
        def edit(docs):
            a, b = first(docs, "cowrie.login.success"), first(docs, "cowrie.client.kex")
            a["session"], b["session"] = b["session"], a["session"]

        self.assertTrue(any("session.id groups" in x for x in changed(edit)))

    def test_new_values_for_every_session_pass(self):
        def edit(docs):
            for d in docs:
                if "session" in d:
                    d["session"]["id"] = "new-" + d["session"]["id"]

        self.assertEqual(changed(edit), [])

    def test_a_changed_type(self):
        def edit(docs):
            first(docs, "cowrie.session.connect")["honeypot"]["dst_port"] = "2223"

        self.assertIn("honeypot.dst_port type int -> str", changed(edit)[0])

    def test_a_missing_repeat_of_an_event_is_named_as_missing(self):
        twice = [i for i, d in enumerate(DOCS) if d["honeypot"]["eventid"] == "cowrie.login.failed"]
        self.assertGreater(len(twice), 1)

        def edit(docs):
            del docs[twice[-1]]

        self.assertEqual(changed(edit), [f"event {twice[-1]} cowrie.login.failed: missing"])

    def test_an_empty_run_fails(self):
        self.assertEqual(golden.findings(MEANING, DOCS, [])[0], ["no documents"])

    def test_a_declaration_holds_only_for_the_result_it_was_written_against(self):
        released = FIXTURE / "expected.ndjson"
        digest = hashlib.sha256(released.read_bytes()).hexdigest()
        with self.subTest("this result"):
            path = self._write(f"# why\nreleased {digest}\nevent 0 x: missing\n")
            self.assertEqual(golden.accepted(path, str(released)), {"event 0 x: missing"})
        with self.subTest("another result"):
            path = self._write(f"released {'0' * 64}\nevent 0 x: missing\n")
            self.assertEqual(golden.accepted(path, str(released)), set())

    def _write(self, text: str) -> str:
        handle = tempfile.NamedTemporaryFile("w", dir=WORK, delete=False)
        handle.write(text)
        handle.close()
        self.addCleanup(Path(handle.name).unlink)
        return handle.name


class TwoStreamTest(unittest.TestCase):
    """Dionaea writes connection records and, per connection, lifecycle records."""

    FIXTURE = ROOT / "addons/dionaea/golden"

    def setUp(self):
        self.meaning = json.loads((self.FIXTURE.parent / "golden-meaning.json").read_text())
        self.docs = [
            json.loads(x) for x in (self.FIXTURE / "expected.ndjson").read_text().splitlines()
        ]

    def failures(self, edit) -> list[str]:
        candidate = copy.deepcopy(self.docs)
        edit(candidate)
        return golden.findings(self.meaning, self.docs, candidate)[0]

    def first(self, docs, origin):
        return next(d for d in docs if d.get("origin") == origin)

    def test_a_lost_lifecycle_record(self):
        def edit(docs):
            docs.remove(self.first(docs, "dionaea.connection.free"))

        self.assertEqual(len(self.failures(edit)), 1)
        self.assertTrue(self.failures(edit)[0].endswith("dionaea.connection.free: missing"))

    def test_a_child_no_longer_tied_to_its_parent(self):
        def edit(docs):
            self.first(docs, "dionaea.connection.link")["data"]["parent"]["id"] = "0"

        self.assertTrue(self.failures(edit)[0].endswith("data.parent.id changed"))

    def test_a_source_replaced_by_the_relay_in_both_copies(self):
        def edit(docs):
            for d in docs:
                for data in (d.get("data"), d.get("honeypot", {}).get("data")):
                    if data and "connection" in data:
                        data["connection"]["remote_ip"] = "10.8.0.1"

        failed = self.failures(edit)
        self.assertTrue(any(f.endswith(" data.connection.remote_ip changed") for f in failed))
        self.assertTrue(any("honeypot.data.connection.remote_ip changed" in f for f in failed))

    def test_the_recorded_result_means_itself(self):
        self.assertEqual(self.failures(lambda docs: None), [])


class CoverageTest(unittest.TestCase):
    def check(self, per_input: dict[str, int]):
        with tempfile.TemporaryDirectory(dir=WORK) as tmp:
            logs = Path(tmp, "logs")
            logs.mkdir()
            (logs / "a.json").write_text("{}\n{}\n")
            events = Path(tmp, "events")
            events.write_text(
                "".join(
                    json.dumps({"log": {"file": {"path": "/logs/a.json"}}, "logset": s}) + "\n"
                    for s, n in per_input.items()
                    for _ in range(n)
                )
            )
            with contextlib.redirect_stdout(io.StringIO()):
                golden.coverage(str(events), str(logs))

    def test_every_input_delivers_every_line(self):
        self.check({"sensors": 2})
        self.check({"sensors": 2, "other": 2})

    def test_a_lost_line_or_an_unread_file_fails(self):
        for per_input in ({"sensors": 1}, {"sensors": 2, "other": 1}, {}):
            with self.subTest(per_input), self.assertRaises(SystemExit):
                self.check(per_input)


class UnpipedTest(unittest.TestCase):
    def test_only_a_template_without_a_default_pipeline(self):
        template = lambda name, settings: (  # noqa: E731
            "curl --data-binary @- <<'JSON'\n"
            + json.dumps({"index_patterns": [name], "template": {"settings": settings}})
            + "\nJSON\n"
        )
        with tempfile.NamedTemporaryFile("w", dir=WORK, delete=False) as setup:
            setup.write(template("plain-*", {}))
            setup.write(template("piped-*", {"index.default_pipeline": "p"}))
        self.addCleanup(Path(setup.name).unlink)
        self.assertEqual(golden.unpiped_patterns(setup.name), ["plain-*"])


if __name__ == "__main__":
    unittest.main()


class FoldersTest(unittest.TestCase):
    """The tool reads below addons/ and its own work folder, and nowhere else."""

    def setUp(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        self.outside = Path(outside.name, "file.ndjson")
        self.outside.write_text("{}\n")
        work = tempfile.TemporaryDirectory(dir=WORK)
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)

    def test_a_file_of_an_addon_or_of_the_run(self):
        own = self.work / "events.ndjson"
        for path in (FIXTURE / "expected.ndjson", FIXTURE / "../golden-meaning.json", own):
            with self.subTest(path):
                self.assertEqual(golden.inside(str(path)), path.resolve())

    def test_a_path_outside(self):
        link, folder = self.work / "link", self.work / "folder"
        link.symlink_to(self.outside)
        folder.symlink_to(self.outside.parent)
        climbing = f"{FIXTURE}/../../../tools/golden/golden.py"
        beside = f"{ROOT}/addons-other/file"
        for path in (self.outside, link, folder / "file.ndjson", climbing, beside, "/etc/hostname"):
            with self.subTest(path), self.assertRaises(SystemExit):
                golden.inside(str(path))

    def test_every_command_refuses_a_path_outside(self):
        out, own = str(self.outside), str(FIXTURE / "expected.ndjson")
        meaning = str(FIXTURE.parent / "golden-meaning.json")
        (self.work / "logs").mkdir()
        (self.work / "logs" / "a.json").symlink_to(self.outside)
        for run in (
            lambda: golden.filebeat(out, own),
            lambda: golden.filebeat(meaning, out),
            lambda: golden.simulate_body(out),
            lambda: golden.documents(out, own, own),
            lambda: golden.documents(meaning, out, own),
            lambda: golden.unpiped_patterns(out),
            lambda: golden.coverage(out, str(FIXTURE / "logs")),
            lambda: golden.coverage(own, str(self.outside.parent)),
            lambda: golden.coverage(own, str(self.work / "logs")),
            lambda: golden.compare(out, own, own),
            lambda: golden.compare(meaning, out, own),
            lambda: golden.compare(meaning, own, out),
            lambda: golden.compare(meaning, own, own, out),
        ):
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as end:
                run()
            self.assertIn("not below", str(end.exception.code))
