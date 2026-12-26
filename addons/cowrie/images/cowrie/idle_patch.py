#!/usr/bin/env python3
"""After sign-in, end a connection for silence, not for its age.

Upstream sets the connection's timer once at sign-in and never again: a Telnet
visitor was cut off 180 seconds later and an SSH visitor 300 seconds later,
also in the middle of typing. No real server does that. With this patch
everything a signed-in visitor sends starts the timer again, for up to
SESSION_LIMIT seconds after the connection began, so that nobody can hold a
connection for ever. The time to sign in stays fixed.

The shell's own idle time (`idle_timeout`) is the shorter one and ends a silent
shell with its usual message. For that the Telnet connection now waits
`interactive_timeout`, as the SSH one does, instead of the same `idle_timeout`.

Applied after outcome_patch.py, whose reasons it keeps right: `idle` for a
signed-in visitor who fell silent, `limit` for the time to sign in and for
SESSION_LIMIT. Every anchor must match exactly once.
"""

from pathlib import Path

SRC = Path("/cowrie/cowrie-git/src")
SESSION_LIMIT = 3600

METHOD = f'''    # APIARY: silence ends a session, not its age (idle_patch.py)
    _signed_in: bool = False

    def _may_go_on(self) -> bool:
        """Signed in, and not connected for longer than one session may last."""
        return self._signed_in and time.time() - self.startTime < {SESSION_LIMIT}

'''
REASON = '        self._end_reason = self._end_reason or "limit"\n'
IDLE_REASON = (
    '        self._end_reason = self._end_reason or ("idle" if self._may_go_on() else "limit")\n'
)
ACTIVE = "if self._may_go_on():\n"

# file below src -> [(old, new)]
EDITS: dict[str, list[tuple[str, str]]] = {
    "cowrie/telnet/transport.py": [
        ("    def connectionMade(self):\n", METHOD + "    def connectionMade(self):\n"),
        (
            "            TelnetTransport.dataReceived(self, data)\n",
            f"            {ACTIVE}                self.resetTimeout()\n"
            "            TelnetTransport.dataReceived(self, data)\n",
        ),
        (REASON, IDLE_REASON),
    ],
    "cowrie/telnet/userauth.py": [
        (
            "        self.transport.setTimeout(\n"
            '            CowrieConfig.getint("honeypot", "idle_timeout", fallback=300)\n',
            "        self.transport._signed_in = True\n"
            "        self.transport.setTimeout(\n"
            '            CowrieConfig.getint("honeypot", "interactive_timeout", fallback=300)\n',
        ),
    ],
    "cowrie/ssh/transport.py": [
        (
            "    def timeoutConnection(self) -> None:\n",
            METHOD + "    def timeoutConnection(self) -> None:\n",
        ),
        (
            "        self.buf = self.buf + data\n",
            f"        {ACTIVE}            self.resetTimeout()\n        self.buf = self.buf + data\n",
        ),
        (
            "            self.setTimeout(self.interactive_timeout)\n",
            "            self._signed_in = True\n"
            "            self.setTimeout(self.interactive_timeout)\n",
        ),
        (REASON, IDLE_REASON),
    ],
}


def apply_patch(src: Path) -> str:
    """Apply every edit below `src`; nothing is written unless all anchors match."""
    patched: dict[Path, str] = {}
    for name, edits in EDITS.items():
        target = src / name
        text = target.read_text()
        for old, new in edits:
            found = text.count(old)
            if found != 1:
                raise SystemExit(
                    f"idle_patch: expected 1 match in {target}, found {found}: {old!r}"
                )
            text = text.replace(old, new)
        patched[target] = text
    for target, text in patched.items():
        compile(text, str(target), "exec")
        target.write_text(text)
    return f"idle_patch: patched {len(patched)} files below {src}"


if __name__ == "__main__":
    print(apply_patch(SRC))
