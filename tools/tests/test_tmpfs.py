#!/usr/bin/env python3
"""A tmpfs must stay writable when the same container is started a second time.

The folder a tmpfs is mounted on is made at the first start when the image has none, and a second
start of that container takes its mode (0755, root) for the new tmpfs. So every tmpfs of every stack
needs a mode in the stack, or a folder with that mode in the image.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import apiary_addon as addon  # noqa: E402

OPEN = 0o1777
# Folders that the base of an image brings with mode 1777, measured by starting a container twice.
IN_BASE = {("ghcr.io/xore-inc/honeypot-tanner-phpox", "/tmp")}


def stacks() -> dict[str, dict]:
    """Every stack file, and the stacks of the manifests that have none yet."""
    docs = {
        f.relative_to(ROOT).as_posix(): yaml.safe_load(f.read_text(encoding="utf-8"))
        for f in sorted(ROOT.glob("addons/**/stack.yml"))
    }
    for a in addon.load(addon.Tree(ROOT)):
        path = addon.stack_path(a)
        if path not in docs:
            docs[path] = addon.stack_doc(a)
    return docs


def image_folders(image: str) -> set[str]:
    """The folders our Dockerfile for this image gives mode 1777 (a builder stage counts: its
    folders reach the image through COPY --from, which keeps the mode)."""
    name = image.split("@")[0].rsplit("/", 1)[-1].removeprefix("honeypot-")
    found: set[str] = set()
    for dockerfile in ROOT.glob(f"addons/*/images/{name}/Dockerfile"):
        text = re.sub(r"\\\n", " ", dockerfile.read_text(encoding="utf-8"))
        for args in re.findall(r"\b(?:mkdir -m 1777|chmod 1777) ([^&;\n]+)", text):
            found.update(args.split())
    return found


def unsafe(service: dict) -> list[str]:
    """The tmpfs targets of a service that a second start can leave closed."""
    mounts = [
        (v["target"], v.get("tmpfs", {}).get("mode"))
        for v in service.get("volumes", [])
        if isinstance(v, dict) and v.get("type") == "tmpfs"
    ]
    short = service.get("tmpfs", [])
    mounts += [(t.split(":")[0], None) for t in ([short] if isinstance(short, str) else short)]
    image = service.get("image", "")
    folders = image_folders(image)
    base = {t for name, t in IN_BASE if image.split("@")[0] == name}
    return [t for t, mode in mounts if mode != OPEN and t not in folders | base]


class TmpfsTests(unittest.TestCase):
    def test_every_tmpfs_survives_a_second_start(self):
        bad = [
            f"{path}: {name}: {target}"
            for path, doc in stacks().items()
            for name, service in (doc.get("services") or {}).items()
            for target in unsafe(service)
        ]
        self.assertEqual(
            bad,
            [],
            "set `tmpfs: {mode: 1023}` on the mount, or make the folder with mode 1777 in the image",
        )

    def test_a_tmpfs_without_a_mode_or_a_folder_is_refused(self):
        mount = {"type": "tmpfs", "target": "/data"}
        self.assertEqual(unsafe({"volumes": [mount]}), ["/data"])
        self.assertEqual(unsafe({"tmpfs": ["/data:size=1m"]}), ["/data"])
        self.assertEqual(unsafe({"volumes": [{**mount, "tmpfs": {"mode": 0o755}}]}), ["/data"])
        self.assertEqual(unsafe({"volumes": [{**mount, "tmpfs": {"mode": OPEN}}]}), [])
        self.assertEqual(unsafe({"volumes": [{**mount, "target": "/tmp"}]}), ["/tmp"])
        cowrie = {"type": "tmpfs", "target": "/cowrie/cowrie-git/txtcmds"}
        self.assertEqual(
            unsafe({"image": "ghcr.io/xore-inc/honeypot-cowrie@sha256:0", "volumes": [cowrie]}), []
        )


if __name__ == "__main__":
    unittest.main()
