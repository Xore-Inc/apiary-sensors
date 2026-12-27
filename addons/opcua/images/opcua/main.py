"""An OPC UA endpoint with two read-only values of a water intake (APIARY-4471).

Discovery, browse and read; writes are denied. It connects nowhere and knows no device: the values
are made here.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
import os
import random
import re
import signal
import time
from datetime import UTC, datetime
from pathlib import Path

from asyncua import Server, ua
from eventlog import Logger
from front import Front
from processor import MAX_CONTINUATION_POINTS, MAX_OPERATIONS

ENDPOINT = "opc.tcp://gw-intake-01:4840/"
APPLICATION_URI = "urn:gw-intake-01:rheinwerk:dataserver"
NAMESPACE = "urn:rheinwerk:intake:process"
# The persona fields are added by Filebeat (addon.yaml).
STATIC = {"sensor": "opcua", "port": 4840}
CUBIC_METRES_PER_HOUR = ua.EUInformation(
    NamespaceUri="http://www.opcfoundation.org/UA/units/un/cefact",
    UnitId=int.from_bytes(b"MQH"),
    DisplayName=ua.LocalizedText("m\u00b3/h"),
    Description=ua.LocalizedText("cubic metre per hour"),
)


# An address a client says it used: opc.tcp, a full host name or an address literal, our port.
ASKED = re.compile(
    r"opc\.tcp://(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+)(?::4840)?(?:/[!-~]*)?"
)


def asked_address(url: str | None) -> str | None:
    """The client's own address for the server, when an answer may carry it back, else None and
    the answer names the gateway. It is only written back, never resolved or contacted."""
    if not url or len(url) > 200 or not (match := ASKED.fullmatch(url)):
        return None
    host = match[1].strip("[]")
    try:
        return url if ipaddress.ip_address(host).is_global else None
    except ValueError:  # a name: not a bracketed literal gone wrong, not numbers in another form
        return None if match[1].startswith("[") or host.rsplit(".", 1)[-1].isdigit() else url


def flow(now: float, noise: float) -> float:
    """Raw water flow in m3/h: a slow swing over the day and a little noise."""
    return round(
        412.0 + 38.0 * math.sin(now / 86400 * 2 * math.pi) + 6.0 * math.sin(now / 900) + noise, 1
    )


async def build() -> tuple[Server, ua.NodeId]:
    server = Server()
    await server.init()
    server.set_endpoint(ENDPOINT)
    # Discovery answers with the address the client used (OPC UA Part 4, GetEndpoints), so that
    # it can go on from there; never with an address of this side.
    server.set_match_discovery_client_ip(False)
    own = server.iserver._mangle_endpoint_url
    server.iserver._mangle_endpoint_url = lambda url, params_ep_url=None, sockname=None: own(
        url, asked_address(params_ep_url)
    )
    server.set_server_name("Intake Data Server")
    server.application_type = ua.ApplicationType.Server
    server.product_uri = "urn:rheinwerk:intake:dataserver"
    server.manufacturer_name = "Rheinwerk Municipal Water"
    await server.set_application_uri(APPLICATION_URI)
    await server.get_node(ua.NodeIds.Server_ServerArray).write_value([APPLICATION_URI])
    await server.set_build_info(
        server.product_uri,
        server.manufacturer_name,
        "Intake Data Server",
        "2.3.1",
        "418",
        datetime(2025, 3, 11, tzinfo=UTC),
    )
    server.set_security_policy([ua.SecurityPolicyType.NoSecurity])
    server.set_identity_tokens([ua.AnonymousIdentityToken])
    index = await server.register_namespace(NAMESPACE)
    await describe(server)
    intake = await server.nodes.objects.add_object_with_id(
        ua.NodeId("Intake", index), ua.QualifiedName("Intake", index)
    )
    value = await intake.add_variable_with_id(
        ua.NodeId("Intake.RawWaterFlow", index),
        ua.QualifiedName("RawWaterFlow", index),
        ua.Variant(flow(time.time(), 0.0), ua.VariantType.Double),
    )
    for name, content in (
        ("EURange", ua.Range(Low=0.0, High=800.0)),
        ("EngineeringUnits", CUBIC_METRES_PER_HOUR),
    ):
        await value.add_property_with_id(
            ua.NodeId(f"Intake.RawWaterFlow.{name}", index),
            ua.QualifiedName(name, 0),
            ua.Variant(content, ua.VariantType.ExtensionObject),
        )
    await intake.add_variable_with_id(
        ua.NodeId("Intake.Pump1Running", index),
        ua.QualifiedName("Pump1Running", index),
        ua.Variant(True, ua.VariantType.Boolean),
    )
    # What Server.start() does before it listens; the listening here is Front's.
    await server._setup_server_nodes()
    await server.iserver.start()
    return server, value.nodeid


async def describe(server: Server) -> None:
    """What the server says it can do: a small one, and the bounds it really keeps."""
    limits = {
        name: MAX_OPERATIONS
        for name in dir(ua.ObjectIds)
        if name.startswith("Server_ServerCapabilities_OperationLimits_Max")
    }
    for name, value in limits.items():
        await server.get_node(ua.NodeId(getattr(ua.ObjectIds, name))).write_value(
            value, ua.VariantType.UInt32
        )
    points = (("Browse", MAX_CONTINUATION_POINTS), ("Query", 0), ("History", 0))
    for name, value in points:
        node = ua.NodeId(
            getattr(ua.ObjectIds, f"Server_ServerCapabilities_Max{name}ContinuationPoints")
        )
        await server.get_node(node).write_value(value, ua.VariantType.UInt16)
    for node, value in (
        (
            ua.ObjectIds.Server_ServerCapabilities_ServerProfileArray,
            "http://opcfoundation.org/UA-Profile/Server/NanoEmbeddedDevice2017",
        ),
        (ua.ObjectIds.Server_ServerCapabilities_LocaleIdArray, "en-US"),
    ):
        await server.get_node(ua.NodeId(node)).write_value([value], ua.VariantType.String)
    for node, value, kind in (
        (
            ua.ObjectIds.Server_ServerCapabilities_MinSupportedSampleRate,
            100.0,
            ua.VariantType.Double,
        ),
        (ua.ObjectIds.Server_Auditing, False, ua.VariantType.Boolean),
    ):
        await server.get_node(ua.NodeId(node)).write_value(value, kind)


async def every(seconds: float, work) -> None:
    while True:
        await asyncio.sleep(seconds)
        await work()


async def run() -> None:
    # The library logs what visitors send; the events are the only record.
    logging.getLogger("asyncua").setLevel(logging.CRITICAL + 1)
    address = os.environ.get("LISTEN_ADDR", ":4840")
    host, _, port = address.rpartition(":")
    marker = os.environ.get("LOG_INIT_MARKER", "/markers/log-init.done")
    while marker != "none" and not Path(marker).exists():
        await asyncio.sleep(3)
    log = Logger(
        os.environ.get("LOG_PATH"), STATIC, int(os.environ.get("LOG_MAX_BYTES", str(64 << 20)))
    )
    server, flow_node = await build()
    front = Front(server, log, os.environ.get("PROXY_PROTOCOL") == "1")
    listener = await asyncio.start_server(
        front.serve, host or None, int(port), limit=4096, backlog=64
    )

    async def measure() -> None:
        value = flow(time.time(), random.uniform(-1.5, 1.5))
        await server.get_node(flow_node).write_value(value)

    async def flush() -> None:
        log.flush(False)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)
    tasks = [asyncio.create_task(every(2, measure)), asyncio.create_task(every(60, flush))]
    await stop.wait()
    listener.close()
    for task in tasks:
        task.cancel()
    log.flush(True)


if __name__ == "__main__":
    asyncio.run(run())
