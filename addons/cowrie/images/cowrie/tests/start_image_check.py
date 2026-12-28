#!/usr/bin/env python3
"""Run inside the image build, as root: the image's own start script with a made-up
other machine, once for every start that must not happen. cowrie itself is a stub."""

import os
import pickle
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path("/cowrie/cowrie-git")
HONEYFS, TREE, ANSWERS = BASE / "honeyfs", BASE / "share/cowrie", BASE / "txtcmds"
STATE = BASE / "var/lib/cowrie"
WHEN = 1_700_000_000
SETTINGS = """[honeypot]
hostname = gateway
sensor_name = cowrie
internet_facing_ip = 192.0.2.1
auth_class = AccountList
contents_path = honeyfs
txtcmds_path = txtcmds
[shell]
filesystem = share/cowrie/fs.pickle
small_device = true
arch = linux-arm-lsb
kernel_version = 9.9.9
kernel_build_string = #0 made up
hardware_platform = armv7l
operating_system = GNU/Linux
boot_time = 1700000000
[ssh]
enabled = false
[telnet]
enabled = true
listen_endpoints = tcp:2223:interface=0.0.0.0 haproxy:tcp:2225:interface=0.0.0.0
[output_jsonlog]
enabled = true
logfile = ${honeypot:log_path}/cowrie.json
"""


def folder(name, *entries):
    return [name, 1, 0, 0, 0, 0o40755, WHEN, list(entries), None, None]


def program(name, real=None):
    return [name, 2, 0, 0, 9, 0o100755, WHEN, None, None, real]


def empty(place: Path) -> None:
    for entry in place.iterdir():
        shutil.rmtree(entry) if entry.is_dir() and not entry.is_symlink() else entry.unlink()


class Starts(unittest.TestCase):
    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp())
        self.work.chmod(0o755)
        self.addCleanup(shutil.rmtree, self.work)
        self.places = (HONEYFS, TREE, ANSWERS, STATE)
        self.made = [p for p in (STATE, STATE.parent, STATE.parent.parent) if not p.exists()]
        STATE.mkdir(parents=True, exist_ok=True)
        os.chown(STATE, 2000, 2000)
        self.addCleanup(self.tidy)
        stub = self.work / "twistd"
        stub.write_text("print('STARTS')\n")
        self.script = self.work / "entrypoint.sh"
        text = (BASE / "bin/entrypoint.sh").read_text()
        self.script.write_text(text.replace("/cowrie/cowrie-env/bin/twistd", str(stub)))
        self.device = self.work / "device"
        (self.device / "honeyfs.dist/etc").mkdir(parents=True)
        (self.device / "txtcmds.dist/bin").mkdir(parents=True)
        self.put("cowrie.cfg", SETTINGS)
        self.put("accounts.dist", "root:first\n")
        self.put("honeyfs.dist/etc/passwd", "root:x:0:0:root:/root:/bin/ash\n")
        self.put("honeyfs.dist/etc/group", "root:x:0:\n")
        self.put("honeyfs.dist/etc/shadow", "root:!:1:0:99999:7:::\n")
        self.put("txtcmds.dist/bin/ps", "PID\n")
        self.tree(
            folder("bin", program("busybox"), program("ps")), folder("etc", program("shadow"))
        )

    def tidy(self) -> None:
        for place in self.places:
            empty(place)
        for place in self.made:
            place.rmdir()

    def put(self, name: str, text: str) -> None:
        file = self.device / name
        file.write_text(text)
        os.utime(file, (WHEN + 60, WHEN + 60))

    def tree(self, *entries) -> None:
        (self.device / "fs.pickle.dist").write_bytes(pickle.dumps(folder("/", *entries)))

    def start(self, device: str | None = None, **more: str) -> subprocess.CompletedProcess:
        env = {"PATH": os.environ["PATH"], "PYTHONPATH": str(BASE / "src")}
        env |= {"PYTHONDONTWRITEBYTECODE": "1", **more}
        if device is not None:
            env["COWRIE_DEVICE_DIR"] = device
        who = ["setpriv", "--reuid=2000", "--regid=2000", "--clear-groups"]
        return subprocess.run(
            [*who, "sh", str(self.script)],
            cwd=BASE,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def starts(self, device: str | None = None) -> None:
        done = self.start(device)
        self.assertEqual((done.returncode, done.stdout.split()[-1:]), (0, ["STARTS"]), done.stderr)

    def refused(self, reason: str, device: str | None = "", **more: str) -> None:
        before = self.state()
        done = self.start(str(self.device) if device == "" else device, **more)
        self.assertEqual(done.returncode, 78, done.stdout + done.stderr)
        self.assertIn(reason, done.stderr)
        self.assertNotIn("STARTS", done.stdout)
        self.assertEqual(self.state(), before, "a refused start wrote something")

    def state(self) -> list[str]:
        return sorted(str(file) for place in self.places for file in place.rglob("*"))

    def names(self) -> dict[str, list]:
        found = {}

        def walk(node, path):
            for entry in node[7] if isinstance(node[7], list) else []:
                found[f"{path}/{entry[0]}"] = entry
                walk(entry, f"{path}/{entry[0]}")

        with open(TREE / "fs.pickle", "rb") as file:
            walk(pickle.load(file), "")  # noqa: S301 - written by the start above
        return found

    def test_the_other_machine_is_only_its_folder(self) -> None:
        self.starts(str(self.device))
        names = self.names()
        self.assertEqual(sorted(x for x in names if x.count("/") == 1), ["/bin", "/etc"])
        self.assertEqual((HONEYFS / "etc/passwd").read_text().count("\n"), 1)
        self.assertEqual((STATE / "accounts.txt").read_text(), "root:first\n")
        self.assertEqual((STATE / "accounts.txt").stat().st_mode & 0o777, 0o600)
        self.assertEqual(sorted(x.name for x in ANSWERS.rglob("*")), ["bin", "ps"])
        # The tree's date stays, and a file it does not name has the folder's.
        self.assertEqual(int(names["/etc/shadow"][6]), WHEN)
        self.assertEqual(int(names["/etc/group"][6]), WHEN + 60)

    def test_accounts_and_state_stay_over_restarts(self) -> None:
        self.starts(str(self.device))
        (STATE / "accounts.txt").write_text("root:first\nguest:x\n")
        for place in (HONEYFS, TREE, ANSWERS):
            empty(place)
        self.starts(str(self.device))
        self.assertIn("guest:x:1000", (HONEYFS / "etc/passwd").read_text())

    def test_a_folder_without_write_bits(self) -> None:
        for path in sorted(self.device.rglob("*"), reverse=True):
            path.chmod(0o555 if path.is_dir() else 0o444)
        self.starts(str(self.device))

    def test_the_server_and_the_empty_setting(self) -> None:
        self.starts("")
        self.assertIn("/usr/bin/nvidia-smi", self.names())
        self.refused("belongs to the server of this image")
        empty(HONEYFS)
        empty(TREE)
        self.refused("belongs to the server of this image")

    def test_the_server_never_takes_over_another_machine(self) -> None:
        self.starts(str(self.device))
        self.refused("COWRIE_DEVICE_DIR is not set", None)

    def test_another_machine_never_takes_over_a_third(self) -> None:
        self.starts(str(self.device))
        for place in (HONEYFS, TREE, ANSWERS):
            empty(place)
        self.put("cowrie.cfg", SETTINGS.replace("gateway", "other"))
        self.refused("belongs to gateway, not to other")

    def test_left_overs(self) -> None:
        (HONEYFS / "left").write_text("x")
        self.refused("honeyfs is not empty")

    def test_missing_parts(self) -> None:
        self.refused("cowrie.cfg is missing", str(self.work / "nothing"))
        for name in ("cowrie.cfg", "accounts.dist", "fs.pickle.dist", "honeyfs.dist/etc/passwd"):
            with self.subTest(name):
                kept = (self.device / name).read_bytes()
                (self.device / name).unlink()
                self.refused(f"{name} is missing or empty")
                (self.device / name).write_bytes(kept)

    def test_settings_have_to_be_its_own(self) -> None:
        for line in SETTINGS.splitlines():
            if "=" in line and "small_device" not in line:
                with self.subTest(line):
                    self.put("cowrie.cfg", SETTINGS.replace(line + "\n", ""))
                    self.refused("cowrie.cfg")
        for old, new in (
            ("${honeypot:log_path}/cowrie.json", "elsewhere/cowrie.json"),
            ("[output_jsonlog]\nenabled = true", "[output_jsonlog]\nenabled = false"),
            ("[honeypot]\n", "[honeypot]\nlog_path = elsewhere\n"),
        ):
            self.put("cowrie.cfg", SETTINGS.replace(old, new))
            self.refused("does not write its events to var/log/cowrie/cowrie.json")
        self.put("cowrie.cfg", SETTINGS.replace("[ssh]\nenabled = false", "[ssh]\nenabled = true"))
        self.refused("[ssh] version")

    def changed(self, old: str, new: str, reason: str) -> None:
        with self.subTest(new):
            self.assertIn(old, SETTINGS)
            self.put("cowrie.cfg", SETTINGS.replace(old, new))
            self.refused(reason)

    def test_contents_come_from_the_place_the_start_fills(self) -> None:
        for value in ("/", "honeyfs2", "honeyfs/../honeyfs", "/cowrie/cowrie-git/honeyfs.dist"):
            self.changed("= honeyfs", f"= {value}", "[honeypot] contents_path is not honeyfs")

    def test_answers_come_from_the_place_the_start_fills(self) -> None:
        for value in ("txtcmd", "txtcmds.dist", "/device/txtcmds"):
            self.changed("= txtcmds", f"= {value}", "[honeypot] txtcmds_path is not txtcmds")

    def test_the_tree_comes_from_the_place_the_start_fills(self) -> None:
        for value in ("share/cowrie/fs.pickl", "fs.pickle.dist", "src/cowrie/data/fs.pickle"):
            self.changed("= share/cowrie/fs.pickle", f"= {value}", "[shell] filesystem is not")

    def test_accounts_and_files_stay_in_the_mounted_state_folder(self) -> None:
        for option in ("state_path", "download_path", "ttylog_path"):
            self.changed("[shell]", f"{option} = var/other\n[shell]", f"{option} is not")

    def test_the_full_path_of_the_same_place(self) -> None:
        text = SETTINGS
        for place in ("honeyfs", "txtcmds", "share/cowrie/fs.pickle"):
            text = text.replace(f"= {place}", f"= {BASE}/{place}")
        self.put("cowrie.cfg", text)
        self.starts(str(self.device))

    def test_no_setting_comes_from_the_environment(self) -> None:
        self.refused("sets COWRIE_HONEYPOT_CONTENTS_PATH", COWRIE_HONEYPOT_CONTENTS_PATH="/")

    def test_it_listens_where_the_health_check_and_the_relay_ask(self) -> None:
        plain, relay = "tcp:2223:interface=0.0.0.0", "haproxy:tcp:2225:interface=0.0.0.0"
        for value in (relay, plain, f"{plain} {relay.replace('2225', '2226')}"):
            self.changed(f"= {plain} {relay}", f"= {value}", "[telnet] does not listen on")
        self.changed("[telnet]\nenabled = true", "[telnet]\nenabled = false", "[telnet] does not")

    def test_the_settings_of_the_image_are_not_read(self) -> None:
        code = "from cowrie.core.config import CowrieConfig as c; print(c.get('ssh', 'version'))"
        for device in (None, "", str(self.device)):
            with self.subTest(device):
                env = {"PYTHONPATH": str(BASE / "src"), "COWRIE_DEVICE_DIR": device or ""}
                own = BASE / "etc/cowrie.cfg"
                own.parent.mkdir(exist_ok=True)
                own.write_text("[ssh]\nversion = the image's\n")
                self.addCleanup(own.unlink, missing_ok=True)
                said = subprocess.run(
                    [sys.executable, "-c", code], cwd=BASE, env=env, capture_output=True, text=True
                ).stdout
                self.assertEqual("the image's" in said, not device)

    def test_links_and_strangers(self) -> None:
        link = self.device / "honeyfs.dist/etc/mtab"
        for target in ("/proc/mounts", "/etc/hostname", "nowhere", "/etc"):
            with self.subTest(target):
                link.symlink_to(target)
                self.refused("mtab is a link")
                link.unlink()
        for change in ("chown 2000", "chmod g+w"):
            file = self.device / "fs.pickle.dist"
            subprocess.run([*change.split(), str(file)], check=True)
            self.refused("not only root's to write")
            os.chown(file, 0, 0)
            file.chmod(0o644)

    def test_a_tree_that_shows_the_container(self) -> None:
        self.tree(folder("etc", program("mtab", "/proc/mounts")))
        self.refused("points to a file of the container")
        (self.device / "fs.pickle.dist").write_bytes(b"no tree")
        self.refused("fs.pickle.dist")
        self.tree(folder("etc", program(Path("a class"))))
        self.refused("which is no part of a file tree")

    def test_a_tree_that_contains_itself(self) -> None:
        inner = folder("etc")
        inner[7].append(inner)
        self.tree(inner)
        self.refused("etc is in the tree twice")
        shared = folder("lib")
        self.tree(folder("a", shared), folder("b", shared))
        self.refused("lib is in the tree twice")

    def test_contents_of_a_folder_are_a_list(self) -> None:
        for contents in ((program("mtab", "/proc/mounts"),), (), None, {"a": 1}):
            with self.subTest(contents):
                self.tree([*folder("etc")[:7], contents, None, None])
                self.refused("the contents of etc are not a list")

    def test_a_command_about_the_machine_needs_an_answer(self) -> None:
        self.tree(folder("bin", program("dmesg")))
        self.refused("no stored answer for /bin/dmesg")

    def test_the_server_shows_no_file_through_a_link(self) -> None:
        self.starts()
        (HONEYFS / "etc/mounts").symlink_to("/proc/mounts")
        self.starts()
        self.assertNotIn("/etc/mounts", self.names())


if __name__ == "__main__":
    sys.exit(not unittest.main(exit=False).result.wasSuccessful())
