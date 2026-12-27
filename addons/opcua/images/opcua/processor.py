"""The services the sensor answers, and the one place every request is seen.

The protocol itself is asyncua's. This narrows it: discovery, sessions, browse and read are
answered; a write is denied item by item without reaching the address space; everything else,
including the services that would add to the server's lists or nodes, is answered as not
supported. Each request becomes one event with what was asked and how it was answered.

The library's default bounds are generous; the ones here fit a small server.
"""

from __future__ import annotations

import struct

from asyncua import ua
from asyncua.common.utils import ServiceError
from asyncua.server import browse_continuation
from asyncua.server.uaprocessor import UaProcessor
from asyncua.ua import ua_binary
from asyncua.ua.ua_binary import nodeid_from_binary, struct_from_binary, struct_to_binary

# Items in one request, bytes in one answer, unfetched browse results of one session.
MAX_OPERATIONS = 100
MAX_RESPONSE = 384 << 10  # the largest single value, the type dictionary, is 340 KiB
MAX_CONTINUATION_POINTS = 5
# Written values are decoded, to be logged, only in requests up to this size.
MAX_VALUES_BYTES = 2048
ua_binary.MAX_RESHAPE_ELEMENTS = 100
browse_continuation.MAX_CONTINUATION_POINTS = MAX_CONTINUATION_POINTS

# How much of what a visitor sends goes into one event.
MAX_ITEMS = 10
MAX_TEXT = 200

# Services with one result for each item asked for.
ITEM_SERVICES = frozenset("Read Write Browse BrowseNext TranslateBrowsePathsToNodeIds".split())
ANSWERED = frozenset(
    "FindServers GetEndpoints CreateSession ActivateSession CloseSession Browse BrowseNext "
    "TranslateBrowsePathsToNodeIds Read Write CloseSecureChannel".split()
)


def service_name(typeid: ua.NodeId) -> str:
    """The service a request's type stands for. A visitor cannot make up new names."""
    if typeid.NamespaceIndex == 0 and isinstance(typeid.Identifier, int):
        name = ua.ObjectIdNames.get(typeid.Identifier, "")
        if name.endswith("Request_Encoding_DefaultBinary"):
            return name.removesuffix("Request_Encoding_DefaultBinary")
    return "unknown"


def clean(value: object, limit: int = MAX_TEXT) -> str:
    """A visitor's text for a log line: valid, without control characters, and cut."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    text = str(value)[:limit]
    return (
        "".join(c if c >= " " and c != "\x7f" else "�" for c in text)
        .encode("utf-8", "replace")
        .decode("utf-8")
    )


def node(nodeid: ua.NodeId) -> str:
    return clean(nodeid.to_string() if nodeid is not None else "")


def quality(status: ua.StatusCode | None) -> str:
    value = 0 if status is None else status.value
    return ("good", "uncertain", "bad", "bad")[value >> 30]


def request_details(name: str, body) -> dict:
    """What was asked, from a copy of the request's body after its header."""
    if name in ("Write", "Call") and len(body) > MAX_VALUES_BYTES:
        # The number of items leads the request; the values are not worth their decoding.
        return {
            "items": max(0, struct.unpack("<i", body.read(4))[0]),
            "reason": "values not decoded",
        }
    if name == "Read":
        items = struct_from_binary(ua.ReadParameters, body).NodesToRead or []
        return {
            "items": len(items),
            "node_ids": [node(i.NodeId) for i in items[:MAX_ITEMS]],
            "attribute_ids": [int(i.AttributeId) for i in items[:MAX_ITEMS]],
        }
    if name == "Write":
        items = struct_from_binary(ua.WriteParameters, body).NodesToWrite or []
        return {
            "items": len(items),
            "node_ids": [node(i.NodeId) for i in items[:MAX_ITEMS]],
            "values": [
                clean(i.Value.Value.Value if i.Value and i.Value.Value else None, 64)
                for i in items[:MAX_ITEMS]
            ],
        }
    if name == "Browse":
        items = struct_from_binary(ua.BrowseParameters, body).NodesToBrowse or []
        return {"items": len(items), "node_ids": [node(i.NodeId) for i in items[:MAX_ITEMS]]}
    if name == "BrowseNext":
        return {
            "items": len(struct_from_binary(ua.BrowseNextParameters, body).ContinuationPoints or [])
        }
    if name == "TranslateBrowsePathsToNodeIds":
        items = (
            struct_from_binary(ua.TranslateBrowsePathsToNodeIdsParameters, body).BrowsePaths or []
        )
        return {"items": len(items), "node_ids": [node(i.StartingNode) for i in items[:MAX_ITEMS]]}
    if name == "Call":
        items = struct_from_binary(ua.CallParameters, body).MethodsToCall or []
        return {"items": len(items), "node_ids": [node(i.MethodId) for i in items[:MAX_ITEMS]]}
    if name == "CreateSession":
        p = struct_from_binary(ua.CreateSessionParameters, body)
        client = p.ClientDescription
        return {
            "application_uri": clean(client.ApplicationUri or ""),
            "application_name": clean(
                client.ApplicationName.Text if client.ApplicationName else ""
            ),
            "session_name": clean(p.SessionName or ""),
            "endpoint_url": clean(p.EndpointUrl or ""),
        }
    if name == "ActivateSession":
        token = struct_from_binary(ua.ActivateSessionParameters, body).UserIdentityToken
        if isinstance(token, ua.UserNameIdentityToken):
            return {
                "username": clean(token.UserName or ""),
                "password": clean(token.Password or b""),
            }
        return {}
    if name in ("GetEndpoints", "FindServers"):
        kind = ua.GetEndpointsParameters if name == "GetEndpoints" else ua.FindServersParameters
        return {"endpoint_url": clean(struct_from_binary(kind, body).EndpointUrl or "")}
    return {}


def outcome(name: str, response: object) -> dict:
    """How it was answered: the service's status, and for a list of items how many of each kind."""
    if response is None:
        return {"status": "none"}
    status = response.ResponseHeader.ServiceResult
    answer = {"status": clean(status.name)}
    results = getattr(response, "Results", None)
    if results is None:
        results = getattr(getattr(response, "Parameters", None), "Results", None)
    if name in ITEM_SERVICES and isinstance(results, list) and status.is_good():
        codes = [
            r
            if isinstance(r, ua.StatusCode)
            else getattr(r, "StatusCode_", getattr(r, "StatusCode", None))
            for r in results
        ]
        classes = [quality(code) for code in codes]
        answer |= {"results": len(codes)}
        answer |= {f"results_{c}": classes.count(c) for c in ("good", "uncertain", "bad")}
        answer["item_classes"] = classes  # in the order the items were asked for
        bad = [c.name for c in codes if c is not None and not c.is_good()]
        if bad:
            answer["item_status"] = clean(bad[0])
    return answer


class Processor(UaProcessor):
    """One connection's protocol state. `allow_session` says whether another session may be
    opened, `report` takes the event of each request."""

    def __init__(self, iserver, transport, limits, allow_session, report) -> None:
        super().__init__(iserver, transport, limits)
        self.allow_session, self.report = allow_session, report
        self._response, self._items, self._undecoded = None, 0, False
        # Only the channel without security is offered: a certificate sent with it means nothing
        # and is never parsed.
        select = self._connection.select_policy
        self._connection.select_policy = lambda uri, certificate, mode=None: select(uri, None, mode)

    def send_response(self, requesthandle, seqhdr, response, msgtype=ua.MessageType.SecureMessage):
        response.ResponseHeader.RequestHandle = requesthandle
        data = struct_to_binary(response)
        if len(data) > MAX_RESPONSE:
            response = ua.ServiceFault()
            response.ResponseHeader.ServiceResult = ua.StatusCode(
                ua.StatusCodes.BadResponseTooLarge
            )
            response.ResponseHeader.RequestHandle = requesthandle
            data = struct_to_binary(response)
        self._response = response
        self._transport.write(
            self._connection.message_to_binary(
                data, message_type=msgtype, request_id=seqhdr.RequestId
            )
        )

    async def process_message(self, seqhdr, body):
        head = body.copy()
        name = service_name(nodeid_from_binary(head))
        details = {}
        try:
            struct_from_binary(ua.RequestHeader, head)
            details = request_details(name, head)
        except Exception:  # whatever cannot be decoded is still a request
            details = {"reason": "request not decoded"}
        self._response, self._items = None, details.get("items", 0)
        self._undecoded = details.get("reason") == "request not decoded"
        try:
            return await super().process_message(seqhdr, body)
        finally:
            self.report(
                {
                    "event": "opcua_request",
                    "operation": name,
                    **details,
                    **outcome(name, self._response),
                }
            )

    async def _process_message(self, typeid, requesthdr, seqhdr, body):
        name = service_name(typeid)
        if name not in ANSWERED:
            raise ServiceError(ua.StatusCodes.BadServiceUnsupported)
        if self._undecoded:
            raise ServiceError(ua.StatusCodes.BadDecodingError)
        if self._items > MAX_OPERATIONS:
            raise ServiceError(ua.StatusCodes.BadTooManyOperations)
        if name == "CreateSession" and (self.session is not None or not self.allow_session()):
            raise ServiceError(ua.StatusCodes.BadTooManySessions)
        if name == "Write":
            return self._deny_write(requesthdr, seqhdr)
        return await super()._process_message(typeid, requesthdr, seqhdr, body)

    def _deny_write(self, requesthdr, seqhdr) -> bool:
        if self.session is None or not self.session.is_activated():
            raise ServiceError(ua.StatusCodes.BadSessionNotActivated)
        self._check_session_binding(requesthdr)
        response = ua.WriteResponse()
        denied = ua.StatusCode(ua.StatusCodes.BadUserAccessDenied)
        response.Results = [denied] * self._items
        self.send_response(requesthdr.RequestHandle, seqhdr, response)
        return True

    def _session_to_activate(self, requesthdr):
        # A session stays on the connection that opened it.
        session = super()._session_to_activate(requesthdr)
        if session is not self.session:
            raise ServiceError(ua.StatusCodes.BadSessionIdInvalid)
        return session
