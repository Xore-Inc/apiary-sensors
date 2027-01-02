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
    # A module of the service itself: its lines are rewritten by log_lines_patch.py. A name
    # with a third part belongs to a class, which also carries its base classes' lines.
    namespace = str(event.get("log_namespace", ""))
    if namespace.startswith("canarytokens.") and namespace.count(".") == 1:
        return
    if not FRAMEWORK_LINES.fullmatch(format_event(event)):
        event["log_format"] = f"a library reported something {LEFT_OUT}"
        # log.err() puts the traceback into the text; keep it as the failure it is.
        failure = event.get("log_failure") or event.get("failure")
        if failure is not None:
            event["log_failure"] = failure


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
    Failure.__repr__ = lambda failure: f"<Failure {failure.type.__name__}>"
    deliver = LogPublisher.__call__

    def publish(publisher, event):
        _clean_event(event, formatEvent)
        deliver(publisher, event)

    LogPublisher.__call__ = publish
