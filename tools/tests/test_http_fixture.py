"""The web-page fixtures of tools/http_fixture.py (APIARY#4470), with a model stood in for."""

import json
import re
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import http_fixture as fx  # noqa: E402

SENSOR = ROOT / "addons/http-honeypot/images/http-honeypot"
ACCEPTED = SENSOR / "testdata/lab-fixture"

TARGETS, FORMS = {"/", "/login", "/logout"}, {"/login", "/logout"}

DESCRIPTION = {
    "service": "A list of who has borrowed which tool.",
    "organization": "Harbour Workshop",
    "cookie": "sid",
    "sign_out": "/logout",
    "accounts": [{"username": "reader", "password": "open-the-door", "name": "R. Reader"}],
    "pages": [
        {
            "name": "sign-in",
            "path": "/login",
            "kind": "sign_in",
            "label": "Sign in",
            "purpose": "sign in",
        },
        {
            "name": "home",
            "path": "/",
            "kind": "home",
            "label": "Loans",
            "purpose": "the list",
            "menu": True,
        },
        {
            "name": "loan-1",
            "path": "/loans/1",
            "label": "Drill",
            "purpose": "one loan",
            "facts": {"tool": "drill"},
        },
    ],
}


class StandIn(fx.Model):
    """Answers like the model would; bad says which part answers badly first."""

    def __init__(self, bad: str = "") -> None:
        super().__init__("stand-in:1b")
        self.bad = bad
        self.prompts: list[str] = []

    def call(self, method, path, body=None):
        if path == "/api/tags":
            return {"models": [{"name": self.name, "digest": "sha256:abc"}]}
        prompt = body["prompt"]
        self.prompts.append(prompt)
        if '"css"' in prompt:
            answer = {
                "css": "body { margin: 1rem }",
                "header": '<header><a href="/">Loans</a><form method="post" action="/logout">'
                '<button type="submit">Sign out</button></form></header>',
            }
        else:
            page = re.search(r"Page: (\S+)", prompt)[1]
            main = {
                "/login": '<form method="post" action="/login"><label for="u">Name</label>'
                '<input id="u" name="username"><input type="password" name="password">'
                '<button type="submit">Sign in</button></form>',
                "/": '<ul><li><a href="/loans/1">Drill</a></li></ul>',
            }.get(page, "<p>Drill, out since Monday.</p>")
            if self.bad == page:
                self.bad = ""
                main = '<p>x</p><script src="//elsewhere"></script>'
            answer = {"title": "Loans", "main": main}
        return {"response": json.dumps(answer), "eval_count": 10, "done_reason": "stop"}


@pytest.mark.parametrize(
    "page",
    [
        "<script>x()</script>",
        '<p onclick="x()">x</p>',
        '<a href="https://elsewhere.example/">x</a>',
        '<a href="javascript:x()">x</a>',
        '<a href="/elsewhere">x</a>',
        '<img src="/a.png">',
        '<a href="/" srcset="a 1x">x</a>',
        '<meta http-equiv="refresh" content="0;url=/">',
        '<base href="/x/">',
        '<iframe src="/"></iframe>',
        '<form method="get" action="/login"></form>',
        '<form method="post" action="/other"></form>',
        '<input type="file" name="x">',
        "<style>body{background:url(data:x)}</style>",
        "<style>@import 'x';</style>",
        "<style>body{background:u\\72l(x)}</style>",
        "<!-- written by someone -->",
        "<![CDATA[x]]>",
        "<p>This honeypot records you</p>",
        "<p>lorem ipsum</p>",
        "<p>write to a@company.de</p>",
        "<p>host 10.1.2.3</p>",
        "<p>see http://elsewhere</p>",
        "<p>key " + "AKIA" + "ABCDEFGHIJKLMNOP</p>",
        "<div><p>not closed</div>",
        "<p>never closed",
        '<p class="a" class="b">x</p>',
    ],
)
def test_a_page_that_may_not_be_served_is_refused(page):
    with pytest.raises(fx.Refused):
        fx.canonical_page(page, TARGETS, FORMS)


def test_a_page_is_written_out_from_what_was_read():
    page = (
        '<!DOCTYPE html><HTML><body><P CLASS=a>Fish &amp; "chips" &lt;script&gt;'
        "<br/><a href='/'>a@b.example 192.0.2.7</a></p></body></html>"
    )
    once = fx.canonical_page(page, TARGETS, FORMS)
    assert once == (
        '<!doctype html><html><body><p class="a">Fish &amp; "chips" &lt;script&gt;'
        '<br><a href="/">a@b.example 192.0.2.7</a></p></body></html>'
    )
    assert fx.canonical_page(once, TARGETS, FORMS) == once


def test_the_accepted_test_fixture_is_valid_and_has_the_number_the_sensor_expects():
    assert fx.validate(ACCEPTED) == []
    pinned = re.search(r'labDigest = "([0-9a-f]{64})"', (SENSOR / "lab_test.go").read_text())[1]
    assert fx.digest(ACCEPTED) == pinned


@pytest.mark.parametrize(
    "file,change",
    [
        ("routes.json", lambda t: t.replace("/notes/1", "/../etc", 1)),
        ("routes.json", lambda t: t.replace("pages/home.html", "pages/../home.html")),
        ("routes.json", lambda t: t.replace('"auth": true', '"auth": "no"', 1)),
        ("scenario.json", lambda t: t.replace('"cookie": "sid"', '"cookie": "s id"')),
        ("pages/home.html", lambda t: t.replace("<h1>", "<h1 >")),
    ],
)
def test_a_changed_fixture_is_refused(tmp_path, file, change):
    shutil.copytree(ACCEPTED, tmp_path / "f")
    target = tmp_path / "f" / file
    before = target.read_text()
    target.write_text(change(before))
    assert target.read_text() != before
    assert fx.validate(tmp_path / "f")


def test_a_link_in_the_folder_is_refused(tmp_path):
    shutil.copytree(ACCEPTED, tmp_path / "f")
    (tmp_path / "f/pages/extra.html").symlink_to("/etc/hostname")
    assert fx.validate(tmp_path / "f")


def test_generating_records_where_it_came_from_and_repeats_from_the_same_answers(tmp_path):
    first = fx.generate(DESCRIPTION, tmp_path / "a", StandIn())
    second = fx.generate(DESCRIPTION, tmp_path / "b", StandIn())
    assert fx.validate(tmp_path / "a") == []
    assert first["model_digest"] == "sha256:abc" and first["prompt_version"] == fx.PROMPT_VERSION
    assert first["fixture_sha256"] == fx.digest(tmp_path / "a") == second["fixture_sha256"]
    # The accounts and routes are the description's; the model has no say in them.
    scenario = json.loads((tmp_path / "a/scenario.json").read_text())
    assert scenario["accounts"] == [{"username": "reader", "password": "open-the-door"}]
    assert "open-the-door" not in "".join(p.read_text() for p in (tmp_path / "a/pages").iterdir())


def test_a_refused_answer_is_asked_again_and_recorded(tmp_path):
    record = fx.generate(DESCRIPTION, tmp_path / "a", StandIn(bad="/loans/1"))
    assert [r["part"] for r in record["refused"]] == ["loan-1"]
    assert fx.validate(tmp_path / "a") == []


def test_a_part_that_stays_unusable_ends_the_run_without_a_fixture(tmp_path):
    model = StandIn()
    model.call = lambda method, path, body=None: (
        {"models": [{"name": model.name, "digest": "d"}]}
        if path == "/api/tags"
        else {"response": "not json"}
    )
    with pytest.raises(fx.Refused):
        fx.generate(DESCRIPTION, tmp_path / "a", model)
    assert not (tmp_path / "a/scenario.json").exists()


def test_a_model_that_is_not_installed_is_not_pulled(tmp_path):
    model = StandIn()
    model.name = "other:1b"
    model.call = lambda method, path, body=None: {"models": []}
    with pytest.raises(fx.Refused, match="not installed"):
        fx.generate(DESCRIPTION, tmp_path / "a", model)


def test_a_page_name_cannot_lead_out_of_the_folder(tmp_path):
    description = json.loads(json.dumps(DESCRIPTION))
    description["pages"][2]["name"] = "../../outside"
    with pytest.raises(fx.Refused, match="plain word"):
        fx.generate(description, tmp_path / "a", StandIn())
    with pytest.raises(fx.Refused, match="outside"):
        fx.put(tmp_path / "a", "../outside", "x")
