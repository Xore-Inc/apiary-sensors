"""The sensor's own connection limit is a number that counts.

HellPot reads the number start.sh sets only with `restrict_concurrency` on. The limit per
address is the same number (conn_limit_patch.py), because every visitor comes
from the relay's address."""

import importlib.util
import os
import pathlib
import subprocess
import tempfile
import tomllib
import unittest
from unittest import mock

CONTEXT = pathlib.Path(__file__).resolve().parents[1]


class ConnectionLimit(unittest.TestCase):
    def test_the_limit_is_switched_on_and_its_number_is_not_public(self):
        performance = tomllib.loads((CONTEXT / "config.toml").read_text())["performance"]
        self.assertEqual(performance, {"restrict_concurrency": True})

    def start(self, settings):
        """start.sh with a program in the sensor's place that prints its limit."""
        text = (CONTEXT / "start.sh").read_text()
        program = "exec /usr/local/bin/hellpot -c /config.toml"
        self.assertEqual(text.count(program), 1)
        text = text.replace(program, 'echo "$HELLPOT_PERFORMANCE_MAX__WORKERS"')
        done = subprocess.run(
            ["sh", "-c", text],
            env={"PATH": os.environ["PATH"], "SETTINGS_DIR": str(settings)},
            capture_output=True,
            text=True,
            check=True,
        )
        return int(done.stdout), done.stderr

    def test_the_private_number_is_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            limits = pathlib.Path(tmp) / "limits"
            limits.write_text("# private\nMAX_WORKERS = 777\n")
            self.assertEqual(self.start(tmp), (777, ""))
            self.assertEqual(sorted(p.name for p in pathlib.Path(tmp).iterdir()), ["limits"])

    def test_without_one_it_makes_its_own_and_keeps_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, said = self.start(tmp)
            self.assertTrue(150 <= first <= 362, first)
            self.assertIn("MAX_WORKERS", said)
            self.assertNotIn(str(first), said)
            for wrong in ("0", "149", "1001", "9x", ""):
                (pathlib.Path(tmp) / "limits").write_text(f"MAX_WORKERS={wrong}\n")
                self.assertEqual(self.start(tmp)[0], first)
            self.assertEqual((pathlib.Path(tmp) / "own").stat().st_mode & 0o777, 0o600)
        others = {self.start(f"/nowhere/{i}")[0] for i in range(5)}
        self.assertGreater(len(others), 1)
        self.assertIn("cannot be kept", self.start("/nowhere")[1])

    def test_the_limit_per_address_follows_it(self):
        spec = importlib.util.spec_from_file_location("p", CONTEXT / "conn_limit_patch.py")
        patch = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(patch)
        target = mock.Mock()
        target.read_text.return_value = f"\t\t{patch.OLD}\n\t\tConcurrency: config.MaxWorkers,\n"
        with mock.patch.object(patch, "TARGET", target):
            patch.main()
        self.assertIn("MaxConnsPerIP:      config.MaxWorkers,", target.write_text.call_args[0][0])


if __name__ == "__main__":
    unittest.main()
