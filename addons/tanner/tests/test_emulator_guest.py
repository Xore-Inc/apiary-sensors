"""The guest of the emulator VM: its container engine is reachable from the host's root only."""

import subprocess
from pathlib import Path

import pytest

GUEST = Path(__file__).resolve().parents[1] / "images/tanner-sandbox/guest"
VSOCK_PORT = 2375  # ops/emulator-vm in APIARY connects to it


def test_the_engine_has_no_tcp_listener():
    start = (GUEST / "start").read_text()
    assert "tcp://" not in start
    assert "--host=unix:///var/run/docker.sock" in start
    assert f"VSOCK-LISTEN:{VSOCK_PORT}," in start
    assert "EXEC:/usr/local/bin/tanner-sandbox-accept,nofork" in start


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"SOCAT_PEERPORT": "700"}, 0),
        ({"SOCAT_PEERPORT": "1023"}, 0),
        ({"SOCAT_PEERPORT": "1024"}, 1),
        ({"SOCAT_PEERPORT": "60000"}, 1),
        ({}, 1),
    ],
)
def test_the_guest_turns_an_ordinary_port_away(env, code):
    script = (GUEST / "accept").read_text().replace("exec socat", "echo reached #")
    result = subprocess.run(["/bin/sh", "-c", script], env=env, capture_output=True)
    assert result.returncode == code
