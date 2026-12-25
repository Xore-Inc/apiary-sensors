"""The page store SNARE serves: the portal page and the files under /.well-known."""

import json
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

IMAGE = Path(__file__).resolve().parents[1] / "images" / "snare"
sys.path.insert(0, str(IMAGE))

import build_persona  # noqa: E402


class BuildPersonaTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = Path(temporary.name)
        build_persona.build(
            source=IMAGE / "persona", destination=self.store, now=datetime(2027, 1, 15, tzinfo=UTC)
        )
        self.meta = json.loads((self.store / "meta.json").read_text(encoding="utf-8"))

    def body(self, path):
        return (self.store / self.meta[path]["hash"]).read_bytes()

    def test_paths_served(self):
        self.assertEqual(
            sorted(self.meta),
            [
                "/",
                "/.well-known/embodiment.json",
                "/.well-known/security.txt",
                "/index.html",
                "/status_404",
            ],
        )

    def test_well_known_headers_match_the_portal_page(self):
        portal = self.meta["/"]["headers"]
        for path, content_type in (
            ("/.well-known/security.txt", "text/plain; charset=utf-8"),
            ("/.well-known/embodiment.json", "application/json"),
        ):
            headers = self.meta[path]["headers"]
            self.assertEqual(headers[0], {"Content-Type": content_type})
            self.assertEqual(headers[1:], portal[1:])

    def test_security_txt_has_a_contact_and_a_future_expiry(self):
        lines = self.body("/.well-known/security.txt").decode().splitlines()
        self.assertIn("Contact: mailto:security@meridian.example", lines)
        self.assertIn("Expires: 2027-11-11T00:00:00Z", lines)

    def test_well_known_files_take_nothing_from_a_visitor(self):
        document = json.loads(self.body("/.well-known/embodiment.json"))
        self.assertEqual(sorted(document), ["contact", "description", "name", "operator"])
        for name in build_persona.WELL_KNOWN:
            body = self.body(f"/.well-known/{name}").lower()
            for word in (b"http://", b"https://", b"<form", b"password", b"token"):
                self.assertNotIn(word, body)


if __name__ == "__main__":
    unittest.main()
