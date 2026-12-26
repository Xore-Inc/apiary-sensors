#!/usr/bin/env python3
"""Record why a session ended and why a download failed.

Upstream's cowrie.session.closed says how long a connection lasted, not who
ended it, and a download that brought nothing is recorded like one that
brought a file. This patch adds, without changing what a visitor sees:

end_reason on cowrie.session.closed, the first cause that applies:
  client    the visitor closed the connection (nothing on our side did)
  finished  the shell or command had ended: exit, end of input, command done
  idle      no input for the idle time
  limit     a fixed limit: time to sign in, total time, tries, amount of data
  protocol  we dropped a connection that did not speak the protocol
  restart   the decoy itself was shutting down

error on cowrie.session.file_download.failed, and that event instead of
cowrie.session.file_download when
  - the server sent no data,
  - the answer was a redirect that the command does not follow (curl); the
    page stays in the visitor's own file, but it is no payload,
  - we did not fetch at all: the per-host request limit, or an address the
    decoy must not reach. These left no event before.
A redirect that wget follows to a file is a download of that file.

One visible repair: ftpget of an empty file ended in an error message about a
missing local path. It now leaves an empty file, as wget and tftp do.

Every anchor must match exactly once, so an upstream change fails the build
instead of dropping a field.
"""

from pathlib import Path

SRC = Path("/cowrie/cowrie-git/src")
MARKER = "# APIARY: session and download outcome"

NOT_FETCHED_LIMIT = "not fetched: request limit for this host reached"
NOT_FETCHED_ADDRESS = "not fetched: unknown host or blocked address"

# file below src -> [(old, new)]
EDITS: dict[str, list[tuple[str, str]]] = {
    "cowrie/core/events.py": [
        (
            "        self.stopped: bool = False\n",
            f"        self.stopped: bool = False\n        {MARKER}\n"
            "        self.restarting: bool = False\n",
        ),
        (
            "    def registerShutdown(self, reactor: Any) -> None:\n",
            '''    def shutting_down(self) -> None:
        """The decoy stops: connections still open end because of that."""
        self.restarting = True

    def registerShutdown(self, reactor: Any) -> None:
''',
        ),
        (
            "        self._root: EventLog = self\n",
            "        self._root: EventLog = self\n        self._end_reason: str | None = None\n",
        ),
        (
            '''    def session_closed(self, duration_ms: int) -> None:
        """Announce the connection's end and mark the emitter closed."""
''',
            '''    def ending(self, reason: str) -> None:
        """Note what is about to end this connection. The first cause counts."""
        if self._root._end_reason is None:
            self._root._end_reason = reason

    def going_on(self) -> None:
        """A further shell or command started on the same connection."""
        self._root._end_reason = None

    def session_closed(self, duration_ms: int, reason: str | None = None) -> None:
        """Announce the connection's end and mark the emitter closed. A cause
        noted on the emitter comes before the transport's own ``reason``."""
        end_reason = self._root._end_reason or reason
        if end_reason is None:
            end_reason = "restart" if self.dispatcher.restarting else "client"
''',
        ),
        (
            "            duration_ms=duration_ms,\n",
            "            duration_ms=duration_ms,\n            end_reason=end_reason,\n",
        ),
    ],
    "twisted/plugins/cowrie_plugin.py": [
        (
            "        self.dispatcher.registerShutdown(reactor)\n",
            "        self.dispatcher.registerShutdown(reactor)\n"
            "        reactor.addSystemEventTrigger(\n"
            '            "before", "shutdown", self.dispatcher.shutting_down\n'
            "        )\n",
        ),
    ],
    # The transports keep the cause themselves: behind a PROXY header the
    # emitter does not exist before the visitor's first byte.
    "cowrie/telnet/transport.py": [
        (
            "    _emit_connect_pending: bool = False\n",
            "    _emit_connect_pending: bool = False\n    _end_reason: str | None = None\n",
        ),
        (
            "            if self.transport:\n                self.transport.loseConnection()\n            return\n",
            '            self._end_reason = self._end_reason or "protocol"\n'
            "            if self.transport:\n                self.transport.loseConnection()\n            return\n",
        ),
        (
            '        self._log.info("Timeout reached in CowrieTelnetTransport")\n',
            '        self._log.info("Timeout reached in CowrieTelnetTransport")\n'
            '        self._end_reason = self._end_reason or "limit"\n',
        ),
        (
            "self.events.session_closed(duration_ms)",
            "self.events.session_closed(duration_ms, self._end_reason)",
        ),
    ],
    "cowrie/ssh/transport.py": [
        (
            "    auth_timeout: int = CowrieConfig.getint(\n",
            "    _end_reason: str | None = None\n    auth_timeout: int = CowrieConfig.getint(\n",
        ),
        (
            '            self._log.info("Duplicate KEXINIT during key exchange, disconnecting")\n',
            '            self._log.info("Duplicate KEXINIT during key exchange, disconnecting")\n'
            '            self._end_reason = self._end_reason or "protocol"\n',
        ),
        (
            '        self.transport.write(b"Protocol major versions differ.\\n")\n',
            '        self.transport.write(b"Protocol major versions differ.\\n")\n'
            '        self._end_reason = self._end_reason or "protocol"\n',
        ),
        (
            '                self.transport.write(b"Invalid SSH identification string.\\n")\n',
            '                self.transport.write(b"Invalid SSH identification string.\\n")\n'
            '                self._end_reason = self._end_reason or "protocol"\n',
        ),
        (
            "                    data=payload[:256].hex(),\n                )\n",
            "                    data=payload[:256].hex(),\n                )\n"
            '            self._end_reason = self._end_reason or "protocol"\n',
        ),
        (
            '        self._log.info("Timeout reached in HoneyPotSSHTransport")\n',
            '        self._log.info("Timeout reached in HoneyPotSSHTransport")\n'
            '        self._end_reason = self._end_reason or "limit"\n',
        ),
        (
            '        if b"bad packet length" not in desc:\n',
            "        too_many = reason == transport.DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE\n"
            '        self._end_reason = self._end_reason or ("limit" if too_many else "protocol")\n'
            '        if b"bad packet length" not in desc:\n',
        ),
        (
            "self.events.session_closed(duration_ms)",
            "self.events.session_closed(duration_ms, self._end_reason)",
        ),
    ],
    "cowrie/insults/insults.py": [
        (
            "                ttylog=self.ttylogFile,\n            )\n            self.loseConnection()\n",
            "                ttylog=self.ttylogFile,\n            )\n"
            '            self.events.ending("limit")\n            self.loseConnection()\n',
        ),
        (
            '            self._log.info("Data upload limit reached")\n',
            '            self._log.info("Data upload limit reached")\n'
            '            self.events.ending("limit")\n',
        ),
    ],
    "cowrie/shell/protocol.py": [
        (
            "    _process_ended: bool = False\n",
            "    _process_ended: bool = False\n\n"
            "    # What it means for this kind of shell when its timer runs out.\n"
            '    timeout_reason: str = "idle"\n',
        ),
        (
            '        self.events.dispatch("cowrie.session.params", "", arch=self.user.server.arch)\n',
            "        self.events.going_on()\n"
            '        self.events.dispatch("cowrie.session.params", "", arch=self.user.server.arch)\n',
        ),
        (
            "        terminal.transport.processEnded(command.process_status(code))\n",
            '        self.events.ending("finished")\n'
            "        terminal.transport.processEnded(command.process_status(code))\n",
        ),
        (
            '        this logs out when connection times out\n        """\n        self.end_process(1)\n',
            '        this logs out when connection times out\n        """\n'
            "        self.events.ending(self.timeout_reason)\n        self.end_process(1)\n",
        ),
        (
            "        self.setTimeout(60)\n",
            '        self.timeout_reason = "limit"\n        self.setTimeout(60)\n',
        ),
    ],
    "cowrie/core/artifact.py": [
        (
            "class Artifact:\n",
            "# A page that is not stored is kept in memory, for one session: not more than this.\n"
            "MAX_KEPT_PAGE = 65536\n\n\nclass Artifact:\n",
        ),
        (
            "    def fileno(self) -> Any:\n",
            '''    def discard(self) -> bytes:
        """Close without storing, and return the beginning of what had arrived."""
        self.fp.seek(0)
        data: bytes = self.fp.read(MAX_KEPT_PAGE)
        self.fp.seek(0)
        self.fp.truncate()
        self.close()
        return data

    def fileno(self) -> Any:
''',
        ),
    ],
    "cowrie/core/download.py": [
        (
            "class BlockedAddress(Exception):\n",
            f'''{MARKER}
NO_DATA = "the server sent no data"
NOT_FETCHED_LIMIT = "{NOT_FETCHED_LIMIT}"
NOT_FETCHED_ADDRESS = "{NOT_FETCHED_ADDRESS}"


def failure_text(failure: Failure) -> str:
    """One short line on why a transfer failed, for the event."""
    if failure.check(CancelledError):
        return "timed out: no more data came"
    value = failure.value
    # treq wraps the cause of a broken response in a list of failures.
    reasons = getattr(value, "reasons", None)
    if reasons:
        value = getattr(reasons[0], "value", reasons[0])
    return (str(value) or type(value).__name__)[:200]


def redirect_text(response: IResponse) -> str:
    """Where a redirect that is not followed points, or "" for any other answer."""
    if not 300 <= response.code < 400:
        return ""
    location = response.headers.getRawHeaders("location") or ["nowhere"]
    return f"redirect (HTTP {{response.code}}) to {{location[0][:200]}}, not followed"


class BlockedAddress(Exception):
''',
        ),
        (
            "from twisted.internet.defer import Deferred, inlineCallbacks, succeed\n",
            "from twisted.internet.defer import (\n    CancelledError,\n    Deferred,\n"
            "    inlineCallbacks,\n    succeed,\n)\n",
        ),
        (
            "    size: int = 0,\n) -> None:\n",
            '    size: int = 0,\n    redirect: str = "",\n) -> None:\n',
        ),
        (
            '''    fake filesystem.
    """
''',
            '''    fake filesystem.

    An answer without data, or a redirect page (``redirect`` says where to),
    is a failed download: the visitor still finds the file, nothing is stored.
    """
    page = artifact.discard() if redirect else None
''',
        ),
        (
            "        command.fs.update_realfile(command.fs.getfile(outfile), artifact.shasumFilename)\n",
            "        if page is None:\n"
            "            node = command.fs.getfile(outfile)\n"
            "            command.fs.update_realfile(node, artifact.shasumFilename)\n"
            "        else:\n"
            "            command.fs.set_contents(outfile, page)\n\n"
            "    if not artifact.shasum:\n"
            "        report_download_failure(command, url, redirect or NO_DATA)\n"
            "        return\n",
        ),
        (
            "def report_download_failure(command: Any, url: str) -> None:\n",
            "def report_download_failure(command: Any, url: str, error: str) -> None:\n",
        ),
        (
            """        "Attempt to download file(s) from URL (%(url)s) failed",
        url=url,
""",
            """        "Attempt to download file(s) from URL (%(url)s) failed: %(error)s",
        url=url,
        error=error,
""",
        ),
    ],
    "cowrie/shell/fs.py": [
        (
            "    def update_realfile(self, f: Node | None, realfile: str) -> None:\n",
            '''    def set_contents(self, path: str, data: bytes) -> None:
        """Give a file its contents without a stored file behind it."""
        self._ensure_private_fs()
        f = self.getfile(path)
        if f is not None:
            f[A_CONTENTS] = data
            f[A_SIZE] = len(data)

    def update_realfile(self, f: Node | None, realfile: str) -> None:
''',
        ),
    ],
    "cowrie/commands/curl.py": [
        (
            "from cowrie.core.download import (\n    BlockedAddress,\n    UnreachableAddress,\n"
            "    capture_download,\n    collect_body,\n    fetch,\n    outbound_rate_limiter,\n"
            "    report_download_failure,\n)\n",
            "from cowrie.core.download import (\n    NOT_FETCHED_ADDRESS,\n    NOT_FETCHED_LIMIT,\n"
            "    BlockedAddress,\n    UnreachableAddress,\n    capture_download,\n    collect_body,\n"
            "    failure_text,\n    fetch,\n    outbound_rate_limiter,\n    redirect_text,\n"
            "    report_download_failure,\n)\n",
        ),
        (
            '                f"curl: (7) Failed to connect to {self.host} port {self.port}: Operation timed out\\n"\n'
            "            )\n            self.exit(7)\n",
            '                f"curl: (7) Failed to connect to {self.host} port {self.port}: Operation timed out\\n"\n'
            "            )\n            report_download_failure(self, url, NOT_FETCHED_LIMIT)\n            self.exit(7)\n",
        ),
        (
            '            self._log.info("Attempt to access blocked network address")\n',
            '            self._log.info("Attempt to access blocked network address")\n'
            "            report_download_failure(self, url, NOT_FETCHED_ADDRESS)\n",
        ),
        (
            "        deferred = collect_body(response, self.collect)\n",
            "        self.redirect = redirect_text(response)\n"
            "        deferred = collect_body(response, self.collect)\n",
        ),
        (
            "        self.artifact.close()\n\n        if self.outfile and not self.silent:\n",
            "        if not self.redirect:\n            self.artifact.close()\n\n"
            "        if self.outfile and not self.silent:\n",
        ),
        (
            "            size=self.currentlength,\n        )\n        self.exit()\n",
            "            size=self.currentlength,\n            redirect=self.redirect,\n        )\n        self.exit()\n",
        ),
        (
            "        report_download_failure(self, self.url.decode())\n",
            "        report_download_failure(self, self.url.decode(), failure_text(response))\n",
        ),
    ],
    "cowrie/commands/wget.py": [
        (
            "from cowrie.core.download import (\n    BlockedAddress,\n    UnreachableAddress,\n"
            "    capture_download,\n    collect_body,\n    fetch,\n    outbound_rate_limiter,\n"
            "    report_download_failure,\n)\n",
            "from cowrie.core.download import (\n    NOT_FETCHED_ADDRESS,\n    NOT_FETCHED_LIMIT,\n"
            "    BlockedAddress,\n    UnreachableAddress,\n    capture_download,\n    collect_body,\n"
            "    failure_text,\n    fetch,\n    outbound_rate_limiter,\n    redirect_text,\n"
            "    report_download_failure,\n)\n",
        ),
        (
            '            self.errorWrite("Retrying.\\n\\n")\n',
            '            self.errorWrite("Retrying.\\n\\n")\n'
            "            report_download_failure(self, url, NOT_FETCHED_LIMIT)\n",
        ),
        (
            '            self._log.info("Attempt to access blocked network address")\n',
            '            self._log.info("Attempt to access blocked network address")\n'
            "            report_download_failure(self, url, NOT_FETCHED_ADDRESS)\n",
        ),
        # An FTP transfer ends in collectioncomplete() too and never redirects.
        (
            "    def handle_CTRL_C(self) -> None:\n",
            '    redirect: str = ""\n\n    def handle_CTRL_C(self) -> None:\n',
        ),
        (
            "        deferred = collect_body(response, self.collect)\n",
            "        self.redirect = redirect_text(response)\n"
            "        deferred = collect_body(response, self.collect)\n",
        ),
        (
            "        self.artifact.close()\n\n        self.totallength = self.currentlength\n",
            "        if not self.redirect:\n            self.artifact.close()\n\n"
            "        self.totallength = self.currentlength\n",
        ),
        (
            "            size=self.currentlength,\n        )\n        self.exit()\n",
            "            size=self.currentlength,\n            redirect=self.redirect,\n        )\n        self.exit()\n",
        ),
        (
            "        report_download_failure(self, self.url.decode())\n",
            "        report_download_failure(self, self.url.decode(), failure_text(response))\n",
        ),
    ],
    "cowrie/commands/tftp.py": [
        (
            "from cowrie.core.download import outbound_rate_limiter\n",
            "from cowrie.core.download import (\n    NO_DATA,\n    NOT_FETCHED_ADDRESS,\n"
            "    NOT_FETCHED_LIMIT,\n    outbound_rate_limiter,\n    report_download_failure,\n)\n",
        ),
        (
            "        # Check rate limit before any outbound traffic\n",
            "        url = f\"tftp://{self.hostname}:{self.port}/{self.file_to_get.lstrip('/')}\"\n"
            "        # Check rate limit before any outbound traffic\n",
        ),
        (
            '            self.write("tftp: Transfer timed out\\n")\n            self.exit(1)\n',
            '            self.write("tftp: Transfer timed out\\n")\n'
            "            report_download_failure(self, url, NOT_FETCHED_LIMIT)\n            self.exit(1)\n",
        ),
        (
            '                self.write(f"tftp: {self.hostname}: Name or service not known\\n")\n',
            '                self.write(f"tftp: {self.hostname}: Name or service not known\\n")\n'
            "                report_download_failure(self, url, NOT_FETCHED_ADDRESS)\n",
        ),
        (
            "                ip=self.host_ip,\n            )\n            self.exit(1)\n",
            "                ip=self.host_ip,\n            )\n"
            "            report_download_failure(self, url, NOT_FETCHED_ADDRESS)\n            self.exit(1)\n",
        ),
        (
            """        self.protocol.events.dispatch(
            "cowrie.session.file_download",
            "Downloaded URL (%(url)s) with SHA-256 %(shasum)s to %(outfile)s",
            url=url,
            outfile=self.artifactFile.shasumFilename,
            shasum=self.artifactFile.shasum,
            destfile=self.file_to_get,
            duplicate=self.artifactFile.duplicate,
        )
""",
            """        if self.artifactFile.shasum:
            self.protocol.events.dispatch(
                "cowrie.session.file_download",
                "Downloaded URL (%(url)s) with SHA-256 %(shasum)s to %(outfile)s",
                url=url,
                outfile=self.artifactFile.shasumFilename,
                shasum=self.artifactFile.shasum,
                destfile=self.file_to_get,
                duplicate=self.artifactFile.duplicate,
            )
        else:
            report_download_failure(self, url, NO_DATA)
""",
        ),
    ],
    "cowrie/commands/ftpget.py": [
        (
            "from cowrie.core.download import outbound_rate_limiter\n",
            "from cowrie.core.download import (\n    NO_DATA,\n    NOT_FETCHED_ADDRESS,\n"
            "    NOT_FETCHED_LIMIT,\n    outbound_rate_limiter,\n    report_download_failure,\n)\n",
        ),
        (
            "        # Rate-limit outbound FTP connections per host (matching wget/curl).\n",
            "        url = f\"ftp://{self.host}/{self.remote_path.lstrip('/')}\"\n"
            "        # Rate-limit outbound FTP connections per host (matching wget/curl).\n",
        ),
        (
            '                "Connection timed out\\n"\n            )\n            self.exit(1)\n',
            '                "Connection timed out\\n"\n            )\n'
            "            report_download_failure(self, url, NOT_FETCHED_LIMIT)\n            self.exit(1)\n",
        ),
        (
            "        if self.resolved_host is None:\n",
            "        if self.resolved_host is None:\n"
            "            report_download_failure(self, url, NOT_FETCHED_ADDRESS)\n",
        ),
        (
            """        self.protocol.events.dispatch(
            "cowrie.session.file_download",
            "Downloaded URL (%(url)s) with SHA-256 %(shasum)s to %(outfile)s",
            url=self.url_log,
            outfile=self.artifactFile.shasumFilename,
            shasum=self.artifactFile.shasum,
            destfile=self.local_file,
            duplicate=self.artifactFile.duplicate,
        )
""",
            """        size = 0
        if self.artifactFile.shasum:
            size = os.path.getsize(self.artifactFile.shasumFilename)
            self.protocol.events.dispatch(
                "cowrie.session.file_download",
                "Downloaded URL (%(url)s) with SHA-256 %(shasum)s to %(outfile)s",
                url=self.url_log,
                outfile=self.artifactFile.shasumFilename,
                shasum=self.artifactFile.shasum,
                destfile=self.local_file,
                duplicate=self.artifactFile.duplicate,
            )
        else:
            report_download_failure(self, self.url_log, NO_DATA)
""",
        ),
        (
            "            os.path.getsize(self.artifactFile.shasumFilename),\n            33188,\n",
            "            size,\n            33188,\n",
        ),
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
                    f"outcome_patch: expected 1 match in {target}, found {found}: {old!r}"
                )
            text = text.replace(old, new)
        patched[target] = text
    for target, text in patched.items():
        compile(text, str(target), "exec")
        target.write_text(text)
    return f"outcome_patch: patched {len(patched)} files below {src}"


if __name__ == "__main__":
    print(apply_patch(SRC))
