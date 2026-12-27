"""The comparison by meaning (tools/golden/golden.py compare): a change that keeps the
counts but loses a join, a source or an instant fails; an added field does not."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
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
        handle = tempfile.NamedTemporaryFile("w", delete=False)
        handle.write(text)
        handle.close()
        self.addCleanup(Path(handle.name).unlink)
        return handle.name


if __name__ == "__main__":
    unittest.main()
