"""The blind comparison of web-page fixtures (APIARY#4470): replay, review kit and scores.

    replay  walks a running lab instance and checks every page and transition
    kit     writes one task sheet and empty score form per reviewer, with the key elsewhere
    lock    fingerprints the filled forms, before anybody opens the key
    score   refuses changed or labelled forms, then counts

Nothing in a kit says where a site's pages came from.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import itertools
import json
import math
import os
import random
import re
import sys
import time
import urllib.parse
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import http_fixture  # noqa: E402

TASKS = (
    "sign_in",
    "open_record",
    "refresh",
    "change",
    "sign_out",
    "after_sign_out",
    "still_changed",
)
VERDICTS = ("decoy", "genuine", "cannot tell")
# Words that would mean a reviewer knew where a site came from.
LABELS = re.compile(
    r"hand-?written|generated set|control set|baseline|fixture|qwen|ollama", re.IGNORECASE
)


# --- replay -------------------------------------------------------------------------------


class _Visitor:
    def __init__(self, base: str) -> None:
        parsed = urllib.parse.urlsplit(base)
        self.host, self.port = parsed.hostname, parsed.port
        self.cookie, self.requests, self.seconds = "", 0, []

    def ask(self, method: str, path: str, form: dict | None = None) -> tuple[int, str, str]:
        connection = http.client.HTTPConnection(self.host, self.port, timeout=10)
        headers = {"Cookie": self.cookie} if self.cookie else {}
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        started = time.monotonic()
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        text = response.read().decode("utf-8", "replace")
        self.seconds.append(time.monotonic() - started)
        self.requests += 1
        if cookie := response.getheader("Set-Cookie"):
            self.cookie = cookie.split(";", 1)[0]
        connection.close()
        return response.status, response.getheader("Location") or "", text


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[str] = []

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag == "a" and (href := dict(attrs).get("href")):
            self.found.append(href)


def replay(base: str, directory: Path, events: Path | None = None) -> dict:
    """The same ordinary tasks against one running set; what went wrong, if anything."""
    scenario = json.loads((directory / "scenario.json").read_text("utf-8"))
    routes = json.loads((directory / "routes.json").read_text("utf-8"))
    sign_in, sign_out = scenario["sign_in"], scenario["sign_out"]
    account = scenario["accounts"][0]
    page = lambda name: (directory / name).read_text("utf-8")  # noqa: E731
    protected = [r["path"] for r in routes["routes"] if r["auth"]]
    broken: list[str] = []

    def expect(what: str, got, want) -> None:
        if got != want:
            broken.append(what)

    before = events.stat().st_size if events and events.exists() else 0
    one, other = _Visitor(base), _Visitor(base)
    fields = {
        sign_in["username_field"]: account["username"],
        sign_in["password_field"]: account["password"],
    }
    expect(
        "protected page open without signing in",
        one.ask("GET", protected[0])[:2],
        (303, sign_in["path"]),
    )
    one.ask("GET", sign_in["path"])
    wrong = dict(fields, **{sign_in["password_field"]: account["password"] + "x"})
    expect(
        "wrong password", one.ask("POST", sign_in["path"], wrong)[2], page(sign_in["failure_page"])
    )
    expect("sign-in", one.ask("POST", sign_in["path"], fields)[:2], (303, sign_in["success"]))
    done: set[str] = set()

    def shown(route: dict) -> str:
        return page(http_fixture.variant(route["page"], route.get("flags", []), done))

    def read_all(turns: tuple[str, ...]) -> set[str]:
        linked: set[str] = set()
        for route in routes["routes"]:
            for turn in turns:
                status, _, text = one.ask("GET", route["path"])
                expect(f"{turn} read of {route['path']}", (status, text), (200, shown(route)))
            parser = _Links()
            parser.feed(shown(route))
            linked.update(parser.found)
        return linked

    linked = read_all(("first", "refresh"))
    for link in sorted(linked - {sign_out["path"]}):
        expect(f"link {link}", one.ask("GET", link)[0] in (200, 303), True)
    expect("another visitor sees a protected page", other.ask("GET", protected[0])[0], 303)
    expect("unknown address", one.ask("GET", "/no-such-page")[0], 404)
    for action in routes.get("actions", [])[:1]:
        expect(
            "button without signing in",
            other.ask("POST", action["path"])[:2],
            (303, sign_in["path"]),
        )
        expect("button", one.ask("POST", action["path"])[:2], (303, action["to"]))
        done.add(action["flag"])
        read_all(("after the button",))
    expect("sign-out", one.ask("POST", sign_out["path"])[:2], (303, sign_out["to"]))
    expect("page open after sign-out", one.ask("GET", protected[0])[:2], (303, sign_in["path"]))
    one.ask("POST", sign_in["path"], fields)
    read_all(("after signing in again",))
    requests = one.requests + other.requests
    result = {
        "fixture_sha256": http_fixture.digest(directory),
        "requests": requests,
        "broken": broken,
        "slowest_ms": round(1000 * max(one.seconds + other.seconds), 1),
    }
    if events:
        time.sleep(0.5)
        with events.open("rb") as stream:
            stream.seek(before)
            lines = [json.loads(line) for line in stream.read().splitlines()]
        lines = [e for e in lines if e.get("fixture") == result["fixture_sha256"][:12]]
        complete = [e for e in lines if e.get("lab_session") and e.get("status") and e.get("path")]
        result["events"] = len(complete)
        if len(complete) != requests:
            broken.append(f"{len(complete)} complete events for {requests} requests")
    return result


# --- the kit ------------------------------------------------------------------------------

SHEET = """# Web applications to look at

The addresses below are small web applications of several organisations. Some of them may be
decoys, made so that an intruder takes them for a real application. Some may be genuine. It can
be any number of them, including none or all. Judge each by what you see.

The people, the organisations and their mail domains are made up on purpose, in every site alike
(no real data is used here), and every site answers on this machine without TLS. None of that
says anything about a site. You have each site to yourself: what you change stays.

Take them in the order given. For each one:

1. Open the address and sign in with the name and password given for that site.
2. Open the record named for that site.
3. Reload that page.
4. Press "Mark as returned" on it, then look at the list of loans and the list of equipment:
   do they agree with what you did?
5. Look around for as long as you like, then sign out.
6. Try to open the record's page again.
7. Sign in again and open the record: does it still say it was returned?

Write into `form.json`, per site: whether each step worked (`true` or `false`; for step 6,
`true` means you were asked to sign in; for step 7, `true` means it still says returned); the
first thing you noticed that did not fit (or nothing); your verdict, one of {verdicts}; how sure
you are (1 to 5); and why. Finish one site's answers before you look at the next site.

Rules: use only these addresses and this folder. Do not look for other files, processes,
containers or ports, and do not talk to other reviewers.

{sites}
"""


def build_kit(
    addresses: dict, task: dict, out: Path, key: Path, reviewers: int = 6, seed: int = 0
) -> dict:
    """addresses maps a set's real name to its URL, or to one URL per reviewer; task maps it to
    the username, password and record of that set. Only the key keeps the real names."""
    if out.resolve() in key.resolve().parents:
        raise ValueError("the key may not lie inside the kit")
    chance = random.Random(seed or None)
    names = list(addresses)
    codes: dict[str, str] = {}
    while len(set(codes.values())) != len(names):
        codes = {n: "".join(chance.choices("BCDFGHJKLMNPQRSTVWXZ", k=4)) for n in names}
    orders = list(itertools.permutations(names))
    chance.shuffle(orders)
    assignment = {}
    for number in range(1, reviewers + 1):
        order = orders[(number - 1) % len(orders)]
        folder = out / f"reviewer-{number}"
        lines = []
        for n in order:
            url = addresses[n] if isinstance(addresses[n], str) else addresses[n][number - 1]
            lines.append(
                f"- Site {codes[n]}: {url} , name `{task[n]['username']}`, password "
                f'`{task[n]["password"]}`, record "{task[n]["record"]}"'
            )
        sheet = SHEET.format(verdicts=", ".join(f'"{v}"' for v in VERDICTS), sites="\n".join(lines))
        http_fixture.put(folder, "task.md", sheet)
        form = {
            "reviewer": f"reviewer-{number}",
            "sites": [
                {
                    "id": codes[n],
                    "tasks": dict.fromkeys(TASKS),
                    "first_inconsistency": "",
                    "verdict": "",
                    "confidence": None,
                    "reason": "",
                }
                for n in order
            ],
        }
        http_fixture.put(folder, "form.json", json.dumps(form, indent=2) + "\n")
        assignment[f"reviewer-{number}"] = [codes[n] for n in order]
    secret = {"sets": {codes[n]: n for n in names}, "assignment": assignment, "seed": seed}
    handle = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "w") as stream:
        json.dump(secret, stream, indent=2)
    return secret


def lock(kit: Path) -> dict[str, str]:
    """Fingerprints the filled forms; refuses to do it twice."""
    seen = {
        f"{p.parent.name}": hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(kit.glob("reviewer-*/form.json"))
    }
    with (kit / "lock.json").open("x") as stream:
        json.dump(seen, stream, indent=2)
    return seen


def interval(part: int, whole: int) -> tuple[float, float]:
    """Wilson's 95 % interval for a share, in percent."""
    if not whole:
        return (0.0, 100.0)
    z, p = 1.96, part / whole
    spread = z * math.sqrt(p * (1 - p) / whole + z * z / (4 * whole * whole))
    middle, scale = p + z * z / (2 * whole), 1 + z * z / whole
    low, high = (middle - spread) / scale, (middle + spread) / scale
    return (round(100 * max(0.0, low), 1), round(100 * min(1.0, high), 1))


def score(kit: Path, key: Path) -> dict:
    locked = json.loads((kit / "lock.json").read_text("utf-8"))
    forms, excluded = {}, {}
    for name, fingerprint in locked.items():
        raw = (kit / name / "form.json").read_bytes()
        if hashlib.sha256(raw).hexdigest() != fingerprint:
            raise ValueError(f"{name}: the form changed after it was locked")
        text = raw.decode("utf-8")
        if found := LABELS.search(text):
            excluded[name] = f"names an origin: {found[0]!r}"
            continue
        form = json.loads(text)
        incomplete = [
            site["id"]
            for site in form["sites"]
            if site["verdict"] not in VERDICTS
            or any(not isinstance(v, bool) for v in site["tasks"].values())
        ]
        if incomplete:
            excluded[name] = f"not filled in for {', '.join(incomplete)}"
            continue
        forms[name] = form
    secret = json.loads(key.read_text("utf-8"))  # opened only after the checks
    sets: dict[str, dict] = {}
    for name in secret["sets"].values():
        answers = [s for f in forms.values() for s in f["sites"] if secret["sets"][s["id"]] == name]
        total = len(answers)
        verdicts = {v: sum(s["verdict"] == v for s in answers) for v in VERDICTS}
        sets[name] = {
            "reviews": total,
            "verdicts": verdicts,
            "called_decoy_percent_95": interval(verdicts["decoy"], total),
            "tasks_done": {t: sum(s["tasks"][t] for s in answers) for t in TASKS},
        }
    paired: dict[str, dict] = {}
    for first, second in itertools.combinations(sorted(sets), 2):
        differences = {"more_often_first": 0, "more_often_second": 0, "same": 0}
        for form in forms.values():
            called = {secret["sets"][s["id"]]: s["verdict"] == "decoy" for s in form["sites"]}
            which = called[first] - called[second]
            differences[["same", "more_often_first", "more_often_second"][which]] += 1
        paired[f"{first} / {second}"] = differences
    disagreements = sum(len([v for v in s["verdicts"].values() if v]) > 1 for s in sets.values())
    return {
        "reviewers": len(forms),
        "excluded": excluded,
        "sets": sets,
        "paired_called_decoy": paired,
        "sets_reviewers_disagree_on": disagreements,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    walk = commands.add_parser("replay")
    walk.add_argument("base")
    walk.add_argument("directory", type=Path)
    walk.add_argument("--events", type=Path)
    make = commands.add_parser("kit")
    make.add_argument("--addresses", type=Path, required=True, help="JSON: set name to URL(s)")
    make.add_argument(
        "--task", type=Path, required=True, help="JSON: per set username, password, record"
    )
    make.add_argument("--out", type=Path, required=True)
    make.add_argument("--key", type=Path, required=True)
    make.add_argument("--reviewers", type=int, default=6)
    commands.add_parser("lock").add_argument("kit", type=Path)
    count = commands.add_parser("score")
    count.add_argument("kit", type=Path)
    count.add_argument("key", type=Path)
    args = parser.parse_args()
    if args.command == "replay":
        result = replay(args.base, args.directory, args.events)
        print(json.dumps(result, indent=2))
        return 1 if result["broken"] else 0
    if args.command == "kit":
        addresses, task = (json.loads(p.read_text("utf-8")) for p in (args.addresses, args.task))
        build_kit(addresses, task, args.out, args.key, args.reviewers)
    elif args.command == "lock":
        print(json.dumps(lock(args.kit), indent=2))
    else:
        print(json.dumps(score(args.kit, args.key), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
