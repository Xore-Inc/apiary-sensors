"""The sensor's own connection limit is a number that counts.

HellPot reads `max_workers` only with `restrict_concurrency` on. The limit per
address is the same number (conn_limit_patch.py), because every visitor comes
from the relay's address."""

import importlib.util
import pathlib
import tomllib
import unittest
from unittest import mock

CONTEXT = pathlib.Path(__file__).resolve().parents[1]


class ConnectionLimit(unittest.TestCase):
    def test_the_limit_in_the_config_is_switched_on(self):
        performance = tomllib.loads((CONTEXT / "config.toml").read_text())["performance"]
        self.assertIs(performance["restrict_concurrency"], True)
        # More than the relay (64) and the proxied way (16) let through, so that
        # they decide who gets a place, and the container's own check fits in.
        self.assertGreater(performance["max_workers"], 64 + 16)
        self.assertLessEqual(performance["max_workers"], 256)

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
