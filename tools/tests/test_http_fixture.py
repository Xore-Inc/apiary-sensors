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
    "domain": "harbour.example",
    "today": "2026-05-20",
    "cookie": "sid",
    "account": {"username": "reader", "password": "open-the-door", "name": "R. Reader"},
}


def _loan(number, item, borrower, out, due):
    return {
        "number": number,
        "item": item,
        "borrower": borrower,
        "mail": borrower.split()[0].lower() + "@harbour.example",
        "out": out,
        "due": due,
        "handed_out_by": "R. Reader",
        "accessories": "case",
        "condition_out": "good",
    }


RECORDS = {
    "loans": [
        _loan("L-0312", "Drill", "Ana Berg", "2026-05-10", "2026-05-24"),
        _loan("L-0311", "Sander", "Bo Nyman", "2026-05-02", "2026-05-16"),
        _loan("L-0310", "Ladder", "Cy Falk", "2026-05-12", "2026-05-26"),
    ],
    "returned": [
        dict(
            _loan(f"L-03{n:02}", "Jigsaw", "Di Holm", "2026-04-01", "2026-04-15"),
            returned=f"2026-04-{n + 5:02}",
        )
        for n in range(4, 10)
    ],
    "equipment": [{"item": i, "state": "out"} for i in ("Drill", "Sander", "Ladder")]
    + [{"item": i, "state": "in the room"} for i in ("Jigsaw", "Pump")],
    "rules": dict.fromkeys(fx.RULE_FIELDS, "two weeks"),
}


def _labelled(names):
    return "".join(f"<dt>{n.replace('_', ' ')}</dt><dd>{{{{{n}}}}}</dd>" for n in names)


TEMPLATES = {
    "css": "body { margin: 1rem }",
    "header": "<header><strong>Loans</strong>{{nav}}{{account}}</header>",
    "sign_in": {
        "title": "Sign in",
        "main": '<h1>Harbour Workshop</h1>{{message}}<form method="post" action="/login"><label for="u">Name</label>'
        '<input id="u" name="username"><input type="password" name="password">'
        '<button type="submit">Sign in</button></form>',
    },
    "home": {
        "title": "Current loans",
        "main": '<p>{{summary}}</p><table>{{#each}}<tr><td><a href="{{href}}">{{number}}</a></td>'
        "<td>{{item}}</td><td>{{borrower}}</td><td>{{out}}</td><td>{{due}}</td><td>{{status}}</td>"
        "</tr>{{/each}}</table>",
    },
    "history": {
        "title": "Returned loans",
        "main": '<table>{{#each}}<tr><td><a href="{{href}}">{{number}}</a></td>'
        "<td>{{item}}</td><td>{{borrower}}</td><td>{{out}}</td><td>{{returned}}</td></tr>"
        "{{/each}}</table>",
    },
    "record": {
        "title": "{{number}} {{item}}",
        "main": "<h1>{{item}}</h1><dl>"
        + _labelled([*fx.LOAN_FIELDS, "status"])
        + '</dl>{{actions}}<a href="{{home}}">Back</a>',
    },
    "equipment": {
        "title": "Equipment",
        "main": "<table>{{#each}}<tr><td>{{item}}</td><td>{{state}}</td></tr>{{/each}}</table>",
    },
    "rules": {"title": "Rules", "main": "<dl>" + _labelled(fx.RULE_FIELDS) + "</dl>"},
    "not_found": {"title": "Not found", "main": '<p>No page here.</p><a href="{{home}}">Start</a>'},
}


class StandIn(fx.Model):
    """Answers like the model would; bad says which kind of page answers badly first."""

    def __init__(self, bad: str = "") -> None:
        super().__init__("stand-in:1b")
        self.bad = bad
        self.prompts: list[str] = []

    def call(self, method, path, body=None):
        if path == "/api/tags":
            return {"models": [{"name": self.name, "digest": "sha256:abc"}]}
        prompt = body["prompt"]
        self.prompts.append(prompt)
        properties = body["format"]["properties"]
        if "loans" in properties:
            answer = RECORDS
        elif "css" in properties:
            answer = {"css": TEMPLATES["css"], "header": TEMPLATES["header"]}
        else:
            kind = next(k for k, v in fx.PURPOSE.items() if v in prompt)
            answer = TEMPLATES[kind]
            if self.bad == kind:
                self.bad = ""
                answer = dict(answer, main=answer["main"] + "<p>This was lent in 2025.</p>")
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
    # The account and the routes are the program's; the model has no say in them.
    scenario = json.loads((tmp_path / "a/scenario.json").read_text())
    assert scenario["accounts"] == [{"username": "reader", "password": "open-the-door"}]
    assert "open-the-door" not in "".join(p.read_text() for p in (tmp_path / "a/pages").iterdir())


def test_a_refused_answer_is_asked_again_with_the_reason(tmp_path):
    model = StandIn(bad="record")
    record = fx.generate(DESCRIPTION, tmp_path / "a", model)
    assert [r["part"] for r in record["refused"]] == ["record"]
    assert any("was refused" in p and "not a label" in p for p in model.prompts)
    assert fx.validate(tmp_path / "a") == []


def test_every_record_is_rendered_alike_and_shows_only_its_own_values():
    _, routes, pages = fx.render_site(DESCRIPTION, TEMPLATES, RECORDS)
    records = {n: pages[f"pages/loan-{n}.html"] for n in ("312", "311", "310")}
    shapes = {re.sub(r">[^<]*<", "><", re.sub(r"/loans/\d+", "", p)) for p in records.values()}
    assert len(shapes) == 2  # the overdue one has one button more
    for loan in RECORDS["loans"]:
        page = records[loan["number"][-3:]]
        for key in fx.LOAN_FIELDS:
            assert loan[key] in page
        for other in RECORDS["loans"]:
            if other is not loan:
                assert other["borrower"] not in page and other["number"] not in page


def test_the_buttons_change_every_page_that_shows_the_loan():
    _, routes, pages = fx.render_site(DESCRIPTION, TEMPLATES, RECORDS)
    assert [a["path"] for a in routes["actions"]] == [
        "/loans/312/return",
        "/loans/311/return",
        "/loans/310/return",
        "/loans/311/remind",
    ]
    assert "3 loans out" in pages["pages/home.html"]
    assert "2 loans out" in pages["pages/home_r311.html"]
    assert "Ana Berg" not in pages["pages/home_r312.html"]
    assert "No loans are out" in pages["pages/home_r312_r311_r310.html"]
    assert "out (L-0312)" in pages["pages/equipment.html"]
    assert "out (L-0312)" not in pages["pages/equipment_r312.html"]
    assert "overdue<" in pages["pages/loan-311.html"]
    reminded = pages["pages/loan-311_m311.html"]
    assert "reminder sent 2026-05-20" in reminded and "/loans/311/remind" not in reminded
    returned = pages["pages/loan-311_r311.html"]
    assert "returned 2026-05-20" in returned and 'action="/loans/311/' not in returned
    assert returned == pages["pages/loan-311_r311_m311.html"]


@pytest.mark.parametrize(
    "kind,main",
    [
        ("record", lambda t: t.replace("{{mail}}", "ana@harbour.example")),
        ("record", lambda t: t.replace("{{borrower}}", "")),
        ("record", lambda t: t + "<p>Please bring it back soon.</p>"),
        ("record", lambda t: t + "{{due}}"),
        ("record", lambda t: t + "{{notes}}"),
        ("record", lambda t: t + "{{ due }}"),
        ("record", lambda t: t + "<p>Drill</p>"),
        ("home", lambda t: t.replace("{{#each}}", "")),
        ("sign_in", lambda t: t.replace("{{message}}", "")),
    ],
)
def test_a_template_that_drops_adds_or_invents_is_refused(kind, main):
    changed = dict(TEMPLATES[kind], main=main(TEMPLATES[kind]["main"]))
    with pytest.raises(fx.Refused):
        fx.render_site(DESCRIPTION, dict(TEMPLATES, **{kind: changed}), RECORDS)


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r["loans"][0].update(item="Hammer"),
        lambda r: r["loans"][0].update(mail="ana@elsewhere.example"),
        lambda r: r["loans"][0].update(due="2026-05-12"),
        lambda r: r["loans"][1].update(due="2026-05-30"),
        lambda r: r["loans"][1].update(number="L-0312"),
        lambda r: r["loans"][0].update(borrower="{{number}}"),
        lambda r: r["equipment"][3].update(state="sold"),
        lambda r: r["rules"].update(who="see http://elsewhere"),
    ],
)
def test_records_that_contradict_are_refused(change):
    records = json.loads(json.dumps(RECORDS))
    change(records)
    with pytest.raises(fx.Refused):
        fx.render_site(DESCRIPTION, TEMPLATES, records)


@pytest.mark.parametrize(
    "kind,main",
    [
        ("sign_in", lambda t: t.replace("{{message}}", '<p class="error">{{message}}</p>')),
        ("sign_in", lambda t: t.replace("<h1>Harbour Workshop</h1>", "<h1>Sign in</h1>")),
        ("record", lambda t: t.replace("{{actions}}", '<div class="box">{{actions}}</div>')),
        ("home", lambda t: t.replace('<a href="{{href}}">{{number}}</a>', "{{number}}")),
    ],
)
def test_a_fault_a_reviewer_saw_is_refused(kind, main):
    changed = dict(TEMPLATES[kind], main=main(TEMPLATES[kind]["main"]))
    assert changed != TEMPLATES[kind]
    with pytest.raises(fx.Refused):
        fx.render_site(DESCRIPTION, dict(TEMPLATES, **{kind: changed}), RECORDS)


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r["rules"].update(loan_length="at most 10 days"),
        lambda r: r["rules"].update(loan_length="two weeks, three days"),
        lambda r: r["loans"][0].update(due="2026-05-25"),
        lambda r: r["returned"][0].update(returned="2026-03-01"),
        lambda r: r["returned"][0].update(number="L-0100"),
        lambda r: r["returned"].pop(),
    ],
)
def test_records_that_break_the_rules_page_are_refused(change):
    records = json.loads(json.dumps(RECORDS))
    change(records)
    with pytest.raises(fx.Refused):
        fx.render_site(DESCRIPTION, TEMPLATES, records)


def test_a_returned_loan_moves_to_the_history():
    _, routes, pages = fx.render_site(DESCRIPTION, TEMPLATES, RECORDS)
    assert "Ana Berg" not in pages["pages/returned.html"]
    assert "Ana Berg" in pages["pages/returned_r312.html"]
    assert "returned 2026-04-09" in pages["pages/loan-304.html"]
    assert 'action="/loans/304/' not in pages["pages/loan-304.html"]
    assert not any(a["path"].startswith("/loans/304/") for a in routes["actions"])
    assert fx.FRAME_CSS in pages["pages/home.html"]


def test_a_value_is_written_as_text():
    records = json.loads(json.dumps(RECORDS))
    records["loans"][0]["accessories"] = '<b>&"'
    _, _, pages = fx.render_site(DESCRIPTION, TEMPLATES, records)
    assert '&lt;b&gt;&amp;"' in pages["pages/loan-312.html"]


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


def test_a_file_name_cannot_lead_out_of_the_folder(tmp_path):
    with pytest.raises(fx.Refused, match="outside"):
        fx.put(tmp_path / "a", "../outside", "x")
