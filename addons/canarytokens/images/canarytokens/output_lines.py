"""What the token service may put into its own output (copied into the image).

log_lines_patch.py rewrites the lines the service writes itself. This module covers what is
not written line by line: the request lines of the two web servers, the messages of errors
and warnings, and what libraries report. Events, alerts and stored records do not pass
through here.
"""

import logging
import re
import sys
import traceback
import warnings

METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH")
# The parts of the management paths that name what was asked for.
AREAS = (
    "awsinfra",
    "commitsha",
    "create",
    "download",
    "generate",
    "history",
    "manage",
    "nest",
    "resources",
    "settings",
)
# Standard-library loggers the service writes to itself.
OWN_LOGGERS = ("root", "uvicorn", "canarytokens")
LEFT_OUT = "(its message is left out)"
# Lines of the framework that say what the service does and hold no request data.
FRAMEWORK_LINES = re.compile(
    r"Loading \S+\.tac\.\.\.|Loaded\.|twistd [\w. ]+\([^()]*\) starting up\.|"
    r"reactor class: [\w.]+\.|[\w. ()]+ starting on \d+|"
    r"(?:Starting|Stopping) (?:factory|protocol) <[\w.]+ object at 0x[0-9a-f]+>|"
    r"\((?:(?:TCP|UDP) )?Port \d+ Closed\)|Received SIG\w+, shutting down\.|"
    r"Main loop terminated\.|Server Shut Down\.|request answered: [A-Z]+ \d{3}|"
    r"request answered: other \d{3}"
)


def method_name(method):
    return next((name for name in METHODS if name == method), "other")


def visit_line(timestamp, request):
    """The access line of the switchboard's web server."""
    return f"request answered: {method_name(request.method.decode('latin-1'))} {request.code}"


def area(path):
    """The part of a management path that names the kind of request, and nothing else."""
    words = path.split("?", 1)[0].split("/")[1:3]
    return next((f"/{name}" for word in words for name in AREAS if word == name), "/other")


def _request_line(record):
    """uvicorn's access record: client, method, path with query, version, status."""
    if not isinstance(record.args, tuple) or len(record.args) != 5:
        return False
    _, method, path, version, status = record.args
    record.args = ("-", method_name(method), area(path), version, status)
    return True


def _frames(entries):
    return "".join(f"  {filename}:{line} in {name}\n" for filename, line, name in entries)


def _where(entries):
    """The line of the service an error came through, or else where it was raised."""
    sites = [(filename, line) for filename, line, _ in entries]
    own = [s for s in sites if s[0].startswith("/srv/") and "/.venv/" not in s[0]]
    filename, line = (own or sites)[-1]
    return f"{filename}:{line}"


def _handled():
    """For a line written while an error is handled: its kind and place."""
    kind, _, trace = sys.exc_info()
    if not trace:
        return ""
    entries = [(f.filename, f.lineno, f.name) for f in traceback.extract_tb(trace)]
    return f" [{kind.__name__} at {_where(entries)}]"


def _clean_records(make):
    def record_of(*args, **kwargs):
        record = make(*args, **kwargs)
        source = record.name.split(".")[0]
        if source not in OWN_LOGGERS:
            record.msg, record.args = f"a message from {source} {LEFT_OUT}", ()
        if record.exc_info and record.exc_info[0]:
            kind, _, trace = record.exc_info
            where = _frames((f.filename, f.lineno, f.name) for f in traceback.extract_tb(trace))
            record.msg = f"{record.getMessage().strip()}\n{kind.__name__} {LEFT_OUT}\n{where}"
            record.args, record.exc_info, record.exc_text = (), None, None
        elif note := _handled():
            record.msg = f"{record.msg}{note}"
        return record

    return record_of


def _warning(message, category, filename, lineno, file=None, line=None):
    print(f"{filename}:{lineno}: {category.__name__} {LEFT_OUT}", file=sys.stderr)


def _standard_library():
    logging.setLogRecordFactory(_clean_records(logging.getLogRecordFactory()))
    warnings.showwarning = _warning


def frontend():
    """Called by app.py, after uvicorn has set up its loggers."""
    _standard_library()
    logging.getLogger("uvicorn.access").addFilter(_request_line)


def _clean_event(event, format_event):
    # The prefix of a connection names the peer.
    event.pop("log_system", None)
    event.pop("system", None)
    if "fault_note" in event:  # an inner publisher has seen this event already
        return
    # A module of the service itself: its lines are rewritten by log_lines_patch.py. A name
    # with a third part belongs to a class, which also carries its base classes' lines.
    namespace = str(event.get("log_namespace", ""))
    own = namespace.startswith("canarytokens.") and namespace.count(".") == 1
    if not own and not FRAMEWORK_LINES.fullmatch(format_event(event)):
        event["log_format"] = f"a library reported something {LEFT_OUT}"
        # log.err() puts the traceback into the text; keep it as the failure it is.
        failure = event.get("log_failure") or event.get("failure")
        if failure is not None:
            event["log_failure"] = failure
    note = _handled()
    if note and isinstance(event.get("log_format"), str):
        event["log_format"] += "{fault_note}"
        event["fault_note"] = note


def switchboard():
    """Called by switchboard.tac, before the service starts."""
    from twisted.logger import LogPublisher, formatEvent
    from twisted.python.failure import Failure

    _standard_library()

    def print_traceback(failure, file=None, *args, **kwargs):
        if file is None:
            from twisted.python import log

            file = log.logerr
        where = _frames((entry[1], entry[2], entry[0]) for entry in failure.frames)
        file.write(f"Traceback: {failure.type.__name__} {LEFT_OUT}\n{where}")

    Failure.printTraceback = print_traceback

    def represent(failure):
        entries = [(entry[1], entry[2], entry[0]) for entry in failure.frames]
        place = f" at {_where(entries)}" if entries else ""
        return f"<Failure {failure.type.__name__}{place}>"

    Failure.__repr__ = represent
    deliver = LogPublisher.__call__

    def publish(publisher, event):
        _clean_event(event, formatEvent)
        deliver(publisher, event)

    LogPublisher.__call__ = publish
