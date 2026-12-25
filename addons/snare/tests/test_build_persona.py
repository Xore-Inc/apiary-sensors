"""The page store SNARE serves: the portal page and the files under /.well-known."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

IMAGE = Path(__file__).resolve().parents[1] / "images" / "snare"
sys.path.insert(0, str(IMAGE))

import build_persona  # noqa: E402


class BuildPersonaTest(unittest.TestCase):
    def setUp(self):
        self.build("portal.shop-front.net")

    def build(self, setting):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = Path(temporary.name)
        build_persona.build(
            source=IMAGE / "persona",
            destination=self.store,
            now=datetime(2027, 1, 15, tzinfo=UTC),
            setting=setting,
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
        self.assertIn("Contact: mailto:security@portal.shop-front.net", lines)
        self.assertIn("Expires: 2027-07-01T00:00:00Z", lines)

    def test_embodiment_json_gives_its_contact_at_the_public_name(self):
        document = json.loads(self.body("/.well-known/embodiment.json"))
        self.assertEqual(document["contact"], "security@portal.shop-front.net")

    def test_nothing_under_well_known_without_a_public_host_name(self):
        for setting in (
            "",
            "   ",
            "https://portal.shop-front.net",
            "portal.shop-front.net:443",
            "portal.shop-front.net/x",
            "a@portal.shop-front.net",
            "portal.shop-front.net\nContact: mailto:x@y.net",
            "portal",
            "192.0.2.1",
            "-portal.shop-front.net",
            "portal.meridian.example",
            "portal.example.com",
        ):
            with self.subTest(setting=setting), contextlib.redirect_stderr(io.StringIO()) as said:
                self.build(setting)
                self.assertEqual(sorted(self.meta), ["/", "/index.html", "/status_404"])
                self.assertIn("/.well-known/ is not served: SNARE_PUBLIC_HOST", said.getvalue())

    def test_expiry_is_a_calendar_date_less_than_a_year_ahead(self):
        for offset in range(800):
            today = date(2027, 1, 1) + timedelta(days=offset)
            expires = build_persona.expiry(today)
            self.assertEqual(expires.day, 1)
            self.assertIn(expires.month, (1, 7))
            self.assertTrue(120 <= (expires - today).days < 365, (today, expires))

    def test_well_known_files_take_nothing_from_a_visitor(self):
        document = json.loads(self.body("/.well-known/embodiment.json"))
        self.assertEqual(sorted(document), ["contact", "description", "name", "operator"])
        for name in build_persona.WELL_KNOWN:
            body = self.body(f"/.well-known/{name}").lower()
            for word in (b"http://", b"https://", b"<form", b"password", b"token"):
                self.assertNotIn(word, body)


if __name__ == "__main__":
    unittest.main()
