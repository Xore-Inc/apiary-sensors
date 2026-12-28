#!/usr/bin/env python3
"""Tests for tools/apiary_addon.py and for the committed add-ons."""

from __future__ import annotations

import contextlib
import io
import ipaddress
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import apiary_addon as addon  # noqa: E402

EXAMPLE = "example-banner"
DIGEST = "sha256:" + "ab" * 32


def scratch() -> Path:
    """A copy of the add-ons to break."""
    root = Path(tempfile.mkdtemp(prefix="addon-test-"))
    shutil.copytree(ROOT / "addons", root / "addons", symlinks=True)
    shutil.copy(ROOT / "platform.json", root)
    (root / "docs/addons").mkdir(parents=True)
    shutil.copy(ROOT / addon.INVENTORY, root / addon.INVENTORY)
    return root


def run(root: Path, *argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = addon.main(["--root", str(root), *argv])
    return rc, out.getvalue(), err.getvalue()


def snapshot(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def edit(root: Path, rel: str, fn) -> None:
    f = root / rel
    old = f.read_text(encoding="utf-8")
    new = fn(old)
    assert new != old, f"{rel}: the edit changed nothing"
    f.write_text(new, encoding="utf-8")


def platform(root: Path) -> dict:
    return json.loads((root / "platform.json").read_text(encoding="utf-8"))


class Scratch(unittest.TestCase):
    def setUp(self):
        self.root = scratch()
        self.addCleanup(shutil.rmtree, self.root)


class Repository(unittest.TestCase):
    """The committed files."""

    def test_check(self):
        rc, _, err = run(ROOT, "check")
        self.assertEqual((rc, err), (0, ""))

    def test_every_folder_is_self_contained(self):
        for a in addon.enabled(addon.load(addon.Tree(ROOT))):
            d = ROOT / a["_dir"]
            for f in ("addon.yaml", "stack.yml", "README.md"):
                self.assertTrue((d / f).is_file(), f"{a['name']}/{f}")

    def test_platform_file_covers_every_stack(self):
        doc = platform(ROOT)
        files = {p.relative_to(ROOT).as_posix() for p in (ROOT / "addons").glob("*/stack.yml")}
        files |= {
            p.relative_to(ROOT).as_posix()
            for p in (ROOT / "addons").glob("*/companions/*/stack.yml")
        }
        self.assertEqual({s["path"] for s in doc["stacks"]}, files)
        names = {s["name"] for s in doc["stacks"]}
        self.assertEqual(len(names), len(files))
        for part in ("ports", "subnets"):
            self.assertLessEqual({x["stack"] for x in doc[part]}, names)
        for image in doc["images"]:
            self.assertRegex(image["digest"], r"^sha256:[0-9a-f]{64}$")

    def test_parity_covers_every_stack(self):
        rc, out, _ = run(ROOT, "parity", "--against", "HEAD")
        paths = {s["path"] for s in platform(ROOT)["stacks"]}
        self.assertEqual(
            {
                line.split()[-1]
                for line in out.splitlines()
                if "addons/" in line and line.startswith(("same", "NEW", "DIFFERENT"))
            },
            paths,
        )

    def test_sensor_ids_are_unique(self):
        ids = [s["id"] for s in platform(ROOT)["sensors"]]
        self.assertEqual(len(ids), len(set(ids)))


class EnrichmentRows(unittest.TestCase):
    """What the backend learns from the catalogue about a log it has to enrich."""

    def test_the_log_and_the_ports_the_relay_dials(self):
        rows = {a["name"]: addon.enrichment_entry(a) for a in addon.load(addon.Tree(ROOT))}
        self.assertEqual(
            rows["coap"]["enrichment"],
            {
                "roster": "enrich_line",
                "dir": "coap",
                "file": "coap.json",
                "dials": [{"proto": "udp", "port": 5683, "host": 19683}],
            },
        )
        self.assertEqual(rows["endlessh"], {})


class InvalidManifests(Scratch):
    def reject(self, name: str, fn, expect: str) -> None:
        edit(self.root, f"addons/{name}/addon.yaml", fn)
        rc, _, err = run(self.root, "validate")
        self.assertEqual(rc, 1)
        self.assertIn(expect, err)

    def test_unknown_key(self):
        self.reject("endlessh", lambda t: t + "surprise: 1\n", "surprise")

    def test_bad_status(self):
        self.reject(
            "endlessh", lambda t: t.replace("status: enabled", "status: live"), "is not one of"
        )

    def test_unpinned_image(self):
        self.reject("endlessh", lambda t: re.sub(r"@sha256:[0-9a-f]{64}", "", t), "does not match")

    def test_secret_looking_environment(self):
        self.reject(
            "endlessh",
            lambda t: re.sub(r"(\n  environment:\n)", r"\1    API_TOKEN: abc\n", t, count=1),
            "API_TOKEN",
        )

    def test_raw_read_with_roster_ships_twice(self):
        self.reject(
            "endlessh",
            lambda t: t.replace("roster: none", "roster: enrich_flat"),
            "would ship twice",
        )

    def test_a_tunnel_joined_port_is_read_enriched(self):
        """Read raw, its events would keep the relay's address (coap, before it was opened)."""
        self.reject(
            "endlessh",
            lambda t: re.sub(r"attribution: [a-z-]+", "attribution: tunnel-join", t),
            "tunnel-join needs ingest.read_from enriched",
        )

    def test_duplicate_host_port(self):
        other = str(addon.load(addon.Tree(self.root), ["mailoney"])[0]["ports"][0]["host"])
        self.reject("endlessh", lambda t: t.replace("19024", other), "also claimed by")

    def test_duplicate_subnet(self):
        other = addon.load(addon.Tree(self.root), ["mailoney"])[0]["stack"]["subnet"]
        self.reject("endlessh", lambda t: t.replace("10.200.9.0/24", other), "also claimed by")

    def test_public_port_needs_an_attribution(self):
        self.reject(
            "endlessh",
            lambda t: re.sub(r"\n *attribution: [a-z-]+", "", t),
            "public and attribution go together",
        )

    def test_build_context_without_dockerfile(self):
        (self.root / "addons/endlessh/images/endlessh-honeypot/Dockerfile").unlink()
        rc, _, err = run(self.root, "validate")
        self.assertEqual(rc, 1)
        self.assertIn("has no Dockerfile", err)

    def test_stack_inside_the_build_context(self):
        (self.root / "addons/endlessh/images/endlessh-honeypot/stack.yml").write_text("x: 1\n")
        rc, _, err = run(self.root, "validate")
        self.assertEqual(rc, 1)
        self.assertIn("keep it out of the build context", err)


class Render(Scratch):
    def test_hand_edit_of_a_generated_stack_is_caught(self):
        edit(self.root, "addons/endlessh/stack.yml", lambda t: t.replace("19024", "19025"))
        rc, out, err = run(self.root, "check")
        self.assertEqual(rc, 1)
        self.assertIn("19025", out)
        self.assertIn("out of sync", err)

    def test_hand_edit_of_the_platform_file_is_caught(self):
        edit(self.root, "platform.json", lambda t: t.replace("19024", "19025", 1))
        self.assertEqual(run(self.root, "check")[0], 1)

    def test_disable_and_enable_restore_every_byte(self):
        before = snapshot(self.root)
        rc, _, err = run(self.root, "disable", "endlessh")
        self.assertEqual((rc, err), (0, ""))
        self.assertFalse((self.root / "addons/endlessh/stack.yml").exists())
        doc = platform(self.root)
        for part in ("ports", "subnets"):
            self.assertNotIn("sensor-endlessh", {x["stack"] for x in doc[part]})
        self.assertNotIn("/logs/endlessh/*.json", doc["filebeat"]["paths"])
        entry = next(s for s in doc["sensors"] if s["id"] == "endlessh")
        self.assertFalse(entry["active"])
        self.assertEqual(run(self.root, "check")[0], 0)
        self.assertEqual(run(self.root, "enable", "endlessh")[0], 0)
        self.assertEqual(snapshot(self.root), before)

    def test_dry_run_and_unknown_name_change_nothing(self):
        before = snapshot(self.root)
        self.assertEqual(run(self.root, "disable", "endlessh", "--dry-run")[0], 0)
        self.assertEqual(run(self.root, "disable", "endlessh", "nope")[0], 1)
        self.assertEqual(run(self.root, "enable", EXAMPLE)[0], 1)
        self.assertEqual(snapshot(self.root), before)

    def test_second_machine_of_a_sensor(self):
        """cowrie-2's events say cowrie: its ports show there, once cowrie gives up port 23."""
        self.assertEqual(run(self.root, "enable", "cowrie-2")[0], 0)
        rc, _, err = run(self.root, "validate")
        self.assertEqual(rc, 1)
        self.assertIn("public port ('tcp', 23) also claimed by cowrie", err)
        edit(
            self.root,
            "addons/cowrie/addon.yaml",
            lambda t: t.replace("    public: 23\n", "").replace(
                "    container: 2225\n    attribution: proxy-protocol\n", "    container: 2225\n"
            ),
        )
        self.assertEqual(run(self.root, "render")[0], 0)
        self.assertEqual(run(self.root, "check")[0], 0)
        doc = platform(self.root)
        sensors = {s["id"]: s for s in doc["sensors"]}
        self.assertNotIn("cowrie-2", sensors)
        self.assertEqual([p["port"] for p in sensors["cowrie"]["ports"]], [22, 23])
        self.assertEqual(sensors["cowrie"]["attribution"], ["proxy-protocol"])
        # The file cowrie writes is the file the enrichment worker reads (its source cowrie-2).
        stack = yaml.safe_load((self.root / "addons/cowrie-2/stack.yml").read_text())
        mounts = {v["target"]: v.get("source") for v in stack["services"]["cowrie"]["volumes"]}
        logs = "/opt/stacks/apiary/logs/cowrie-2"
        self.assertEqual(mounts["/cowrie/cowrie-git/var/log/cowrie"], logs)
        self.assertEqual(mounts["/cowrie/cowrie-git/var/lib/cowrie"], f"{logs}/lib-cowrie")
        for place in ("honeyfs", "share/cowrie", "txtcmds"):
            self.assertIsNone(
                mounts[f"/cowrie/cowrie-git/{place}"], "a tmpfs, empty at every start"
            )
        manifest = yaml.safe_load((self.root / "addons/cowrie-2/addon.yaml").read_text())
        self.assertEqual(manifest["logs"]["file"], "cowrie.json")
        # The image starts it only when it listens where the health check asks and the relay sends.
        check = (self.root / "addons/cowrie/images/cowrie/bin/device-check.py").read_text()
        asked = stack["services"]["cowrie"]["healthcheck"]["test"][-2]
        for endpoint in (f"tcp:{asked}", f"haproxy:tcp:{manifest['ports'][0]['container']}"):
            self.assertIn(f'"{endpoint}:interface=0.0.0.0"', check)

    def test_events_name_a_known_sensor(self):
        edit(
            self.root,
            "addons/cowrie-2/addon.yaml",
            lambda t: t.replace("    sensor: cowrie\n", "    sensor: nope\n"),
        )
        rc, _, err = run(self.root, "validate")
        self.assertEqual(rc, 1)
        self.assertIn("no add-on nope with a dashboard entry", err)

    def test_filebeat_regions(self):
        begin, end = "# BEGIN GENERATED apiary-addon:", "# END GENERATED apiary-addon:"
        text = "".join(
            f"{i}{begin}{r} (x)\n{i}- old\n{i}{end}{r}\n"
            for i, r in (("      ", "filebeat-paths"), ("  ", "filebeat-personas"))
        )
        out = addon.filebeat_with(text, addon.load(addon.Tree(self.root)))
        self.assertIn("      - /logs/endlessh/*.json\n", out)
        self.assertNotIn("- old", out)
        with self.assertRaises(addon.Problem):
            addon.filebeat_with("nothing here\n", [])


class OwnRepository(unittest.TestCase):
    """An add-on that lives alone in another repository works with this tool."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="addon-own-"))
        self.addCleanup(shutil.rmtree, self.root)
        shutil.copy(ROOT / "addons" / EXAMPLE / "addon.yaml", self.root)
        src = "addons/example-banner/images/example-banner"
        edit(
            self.root,
            "addon.yaml",
            lambda t: t.replace("status: example", "status: enabled").replace(src, "image"),
        )
        (self.root / "image").mkdir()
        (self.root / "image/Dockerfile").write_text("FROM scratch\n")

    def test_render_check_repin(self):
        self.assertEqual(run(self.root, "render")[0], 0)
        self.assertEqual(run(self.root, "check")[0], 0)
        doc = platform(self.root)
        self.assertEqual([s["path"] for s in doc["stacks"]], ["stack.yml"])
        self.assertEqual([s["id"] for s in doc["sensors"]], [EXAMPLE])
        repo = doc["images"][0]["name"]
        self.assertEqual(run(self.root, "repin", EXAMPLE, "--ref", f"{repo}@{DIGEST}")[0], 0)
        self.assertIn(DIGEST, (self.root / "stack.yml").read_text())
        self.assertEqual(run(self.root, "check")[0], 0)


class Repin(Scratch):
    def digests(self, refs: dict[str, str]) -> Path:
        f = self.root / "image-digests.json"
        images = {r: {"repository": r, "ref": ref} for r, ref in refs.items()}
        f.write_text(json.dumps({"schema": 1, "images": images}))
        return f

    def test_one_image_moves_every_add_on_that_runs_it(self):
        repo = "ghcr.io/xore-inc/honeypot-conpot"
        f = self.digests({repo: f"{repo}@{DIGEST}"})
        rc, out, err = run(self.root, "repin", "--digests", str(f))
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(out.count("re-pinned"), 6)
        f.unlink()
        image = next(i for i in platform(self.root)["images"] if i["name"] == repo)
        self.assertEqual(image["digest"], DIGEST)
        self.assertEqual(len(image["stacks"]), 6)
        self.assertEqual(run(self.root, "check")[0], 0)

    def test_companion_stacks_move_too(self):
        repo = "ghcr.io/xore-inc/honeypot-honeyfs-implant"
        f = self.digests({repo: f"{repo}@{DIGEST}"})
        self.assertEqual(run(self.root, "repin", "--digests", str(f))[0], 0)
        stack = self.root / "addons/cowrie/companions/honeyfs-implant/stack.yml"
        self.assertIn(DIGEST, stack.read_text())
        self.assertEqual(run(self.root, "check")[0], 0)

    def test_wrong_repository_or_tag_is_refused(self):
        for ref in (f"ghcr.io/xore-inc/other@{DIGEST}", "ghcr.io/xore-inc/honeypot-mailoney:v1"):
            rc, _, err = run(self.root, "repin", "mailoney", "--ref", ref)
            self.assertEqual(rc, 1)
            self.assertIn("digest-pinned ref of", err)


class SafeWrites(unittest.TestCase):
    """Every write goes through safe_path: nothing lands outside the tree."""

    def test_refuses_paths_outside_the_tree(self):
        root = Path(tempfile.mkdtemp(prefix="addon-safe-"))
        try:
            for bad in ("../escape.txt", "/tmp/escape.txt", "addons/../../escape.txt", "."):
                with self.assertRaises(addon.Problem, msg=bad):
                    addon.write_file(root, bad, "x")
            (root / "link").symlink_to(root.parent)
            with self.assertRaises(addon.Problem):
                addon.write_file(root, "link/escape.txt", "x")
            addon.write_file(root, "addons/ok/addon.yaml", "ok\n")
            self.assertEqual((root / "addons/ok/addon.yaml").read_text(), "ok\n")
            addon.remove_file(root, "addons/ok/addon.yaml")
            self.assertFalse((root / "addons/ok/addon.yaml").exists())
        finally:
            shutil.rmtree(root)


class CustomIndex(unittest.TestCase):
    """The template and pipeline generators (rendered for examples, refused by enable)."""

    def test_custom_index_renders_template_and_pipeline(self):
        root = scratch()
        try:
            custom = (
                "  index: custom\n"
                "  custom:\n"
                "    index: example-banner-v1\n"
                "    logset: example-banner\n"
                "    priority: 470\n"
                "    ilm_policy: honeypot-30d\n"
                "    mappings:\n"
                "      timestamp: { type: date }\n"
                "      line: { type: keyword, ignore_above: 4096 }\n"
                "    processors:\n"
                "      - date: { field: timestamp, formats: [ISO8601], target_field: '@timestamp' }\n"
            )
            edit(
                root,
                f"addons/{EXAMPLE}/addon.yaml",
                lambda t: t.replace("  index: honeypot-v2\n", custom),
            )
            rc, out, err = run(root, "render")
            self.assertEqual(rc, 0, err)
            gen = root / f"addons/{EXAMPLE}/generated"
            tpl = json.loads((gen / "index-template.json").read_text())
            self.assertEqual(tpl["index_patterns"], ["example-banner-v1-*"])
            self.assertEqual(
                tpl["template"]["settings"]["index.default_pipeline"], "example-banner-v1-pipeline"
            )
            self.assertEqual(tpl["template"]["mappings"]["properties"]["line"]["type"], "keyword")
            pipe = json.loads((gen / "ingest-pipeline.json").read_text())
            self.assertEqual(pipe["processors"][-1]["set"]["value"], EXAMPLE)
            fb = yaml.safe_load(
                (gen / "filebeat.yml").read_text().split("# output.elasticsearch")[0]
            )
            self.assertEqual(fb[0]["fields"]["logset"], "example-banner")
            edit(
                root,
                f"addons/{EXAMPLE}/addon.yaml",
                lambda t: t.replace("status: example", "status: disabled"),
            )
            rc, out, err = run(root, "enable", EXAMPLE)
            self.assertNotEqual(rc, 0)
            self.assertIn("reads no add-on files yet", err)
        finally:
            shutil.rmtree(root)


# ----------------------------------------------------------------------------- golden fixtures

DOC_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "10.8.0.0/24",
        "0.0.0.0/32",
        "127.0.0.0/8",
    )
]
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
# Domains that may appear in a fixture: documentation names and the decoys' own personas.
DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
ALLOWED_DOMAIN = re.compile(
    r"(golden\.example|\.example|\.local|\.invalid|^example\.(com|org|net))$|"
    # CHAOS-class probes every DNS scanner sends; not about anyone.
    r"^(version\.bind|hostname\.bind|id\.server)$|"
    # Event ids the sensors write, not host names.
    r"^(cowrie|elasticpot|dionaea)\.[a-z_.]+$|"
    # The scheme of an OPC UA address (opc.tcp://...) and the node ids of addons/opcua, not hosts.
    r"^opc\.tcp$|^Intake\.[A-Za-z0-9]+$",
    re.I,
)


def golden_files() -> list[Path]:
    return sorted(
        p
        for p in (ROOT / "addons").glob("*/golden/**/*")
        if p.is_file() and p.name != ".gitattributes"
    )


class GoldenFixtures(unittest.TestCase):
    def test_fixtures_exist_for_every_sensor(self):
        for a in addon.load(addon.Tree(ROOT)):
            n = a["name"]
            if a["status"] == "example" or a["ingest"]["read_from"] == "none":
                continue
            g = ROOT / "addons" / n / "golden"
            self.assertTrue(list((g / "logs").rglob("*.json")), n)
            for stage in ("filebeat.ndjson", "expected.ndjson"):
                self.assertTrue((g / stage).is_file(), f"{n}/{stage}")

    def test_addresses_are_documentation_ranges(self):
        for f in golden_files():
            text = f.read_text(encoding="utf-8", errors="replace")
            for ip in IPV4.findall(text):
                try:
                    addr = ipaddress.ip_address(ip)
                except ValueError:
                    continue  # version strings and the like
                self.assertTrue(
                    any(addr in n for n in DOC_NETS),
                    f"{f.relative_to(ROOT)}: unredacted address {ip}",
                )

    def test_domains_are_redacted(self):
        for f in golden_files():
            if f.suffix == ".ndjson":
                continue  # derived from the logs below; checked there
            text = f.read_text(encoding="utf-8", errors="replace")
            for host in DOMAIN.findall(text):
                if IPV4.fullmatch(host) or re.fullmatch(r"[\d.]+", host):
                    continue
                if re.search(r"\.(json|eml|log|mmdb|php|ico|toml|bak|txt|env)$", host, re.I):
                    continue  # file names
                self.assertRegex(
                    host, ALLOWED_DOMAIN, f"{f.relative_to(ROOT)}: unredacted name {host}"
                )

    def test_mail_fixture_matches_its_event(self):
        g = ROOT / "addons/mailoney/golden"
        events = [
            json.loads(x) for x in (g / "logs/enriched/mailoney.json").read_text().splitlines() if x
        ]
        bodies = [
            e
            for e in events
            if e["event"] == "mail-body" and (g / "mail" / e["body_path"]).is_file()
        ]
        self.assertTrue(bodies, "a mail-body event with its redacted .eml fixture")
        for e in bodies:
            raw = (g / "mail" / e["body_path"]).read_bytes()
            self.assertEqual(e["size"], len(raw))
            self.assertEqual(e["body_preview"], raw[:512].decode("utf-8", "replace"))
            self.assertIn(b"\r\n", raw, "SMTP DATA keeps CRLF (see golden/.gitattributes)")
            self.assertIn(b"[REDACTED", raw)
        logins = [e for e in events if e["event"] == "login"]
        self.assertTrue(logins, "an AUTH PLAIN login event")
        self.assertTrue(all(e["password"] == "<redacted>" for e in logins))
        expected = [json.loads(x) for x in (g / "expected.ndjson").read_text().splitlines() if x]
        self.assertEqual(len(expected), len(events))
        self.assertTrue(any(d["honeypot"].get("event") == "login" for d in expected))


if __name__ == "__main__":
    unittest.main()
