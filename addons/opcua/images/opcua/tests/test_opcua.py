"""The sensor against the stock client of the same library, over a real socket."""

import asyncio
import io
import json
import socket
import struct
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from asyncua import Client, ua

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import main  # noqa: E402
from asyncua.ua.ua_binary import uatcp_to_binary
from eventlog import MAX_LINE, Budget, Logger, Rates, description, encode, source_key  # noqa: E402
from front import SEND_BUFFER, Front, Limits  # noqa: E402
from processor import MAX_RESPONSE  # noqa: E402

NS = "urn:rheinwerk:intake:process"


@asynccontextmanager
async def sensor(limits=None, proxy=False):
    server, _ = await main.build()
    out = io.BytesIO()
    log = Logger(None, main.STATIC, out=out)
    front = Front(server, log, proxy, limits)
    listener = await asyncio.start_server(front.serve, "127.0.0.1", 0, limit=4096)
    port = listener.sockets[0].getsockname()[1]

    def events():
        return [json.loads(line) for line in out.getvalue().splitlines()]

    try:
        yield f"opc.tcp://127.0.0.1:{port}/", port, events, front, log
    finally:
        listener.close()
        for _ in range(100):
            if not front.processors:
                break
            await asyncio.sleep(0.01)
        await server.iserver.stop()


def operations(events):
    return [e.get("operation") for e in events if e["event"] == "opcua_request"]


async def fails(awaitable, code):
    with pytest.raises(ua.UaStatusCodeError) as caught:
        await awaitable
    assert caught.value.code == code, ua.StatusCode(caught.value.code).name


def test_discovery_names_the_gateway_and_offers_one_way_in():
    async def run():
        async with sensor() as (url, _, events, _, _):
            endpoints = await Client(url).connect_and_get_server_endpoints()
            servers = await Client(url).connect_and_find_servers()
            assert len(endpoints) == 1
            (endpoint,) = endpoints
            assert endpoint.EndpointUrl == main.ENDPOINT
            assert endpoint.SecurityMode == ua.MessageSecurityMode.None_
            assert [t.TokenType for t in endpoint.UserIdentityTokens] == [
                ua.UserTokenType.Anonymous
            ]
            assert [s.ApplicationUri for s in servers] == [main.APPLICATION_URI]
            assert servers[0].DiscoveryUrls == [main.ENDPOINT]
            text = repr(endpoints) + repr(servers)
            assert "freeopcua" not in text.lower() and "python" not in text.lower()
            assert {"GetEndpoints", "FindServers"} <= set(operations(events()))

    asyncio.run(run())


def test_browse_and_typed_read_with_the_items_counted_by_quality():
    async def run():
        async with sensor() as (url, _, events, _, _):
            async with Client(url) as client:
                index = await client.get_namespace_index(NS)
                intake = client.get_node(ua.NodeId("Intake", index))
                folders = [
                    (await n.read_browse_name()).Name
                    for n in await client.nodes.objects.get_children()
                ]
                assert "Intake" in folders
                names = sorted(
                    [(await n.read_browse_name()).Name for n in await intake.get_variables()]
                )
                assert names == ["Pump1Running", "RawWaterFlow"]
                flow = client.get_node(ua.NodeId("Intake.RawWaterFlow", index))
                pump = client.get_node(ua.NodeId("Intake.Pump1Running", index))
                value = await flow.read_data_value()
                assert (
                    value.Value.VariantType == ua.VariantType.Double
                    and 350 < value.Value.Value < 470
                )
                assert (await pump.read_data_value()).Value.VariantType == ua.VariantType.Boolean
                missing = client.get_node(ua.NodeId("Intake.Missing", index))
                await client.uaclient.read_attributes(
                    [flow.nodeid, missing.nodeid, pump.nodeid], ua.AttributeIds.Value
                )
                info = await client.get_node(ua.NodeIds.Server_ServerStatus_BuildInfo).read_value()
                assert info.ManufacturerName == "Rheinwerk Municipal Water"
                assert "freeopcua" not in repr(info).lower()
                assert "freeopcua" not in repr(await client.get_namespace_array()).lower()
            seen = events()
            assert {"CreateSession", "ActivateSession", "Browse", "Read", "CloseSession"} <= set(
                operations(seen)
            )
            three = [e for e in seen if e.get("operation") == "Read" and e.get("items") == 3]
            assert [
                (e["results"], e["results_good"], e["results_uncertain"], e["results_bad"])
                for e in three
            ] == [(3, 2, 0, 1)]
            assert three[0]["status"] == "Good" and three[0]["item_status"] == "BadNodeIdUnknown"
            assert three[0]["item_classes"] == ["good", "bad", "good"]
            assert three[0]["node_ids"][1].endswith("s=Intake.Missing")
            session = {e["session"] for e in seen}
            assert len(session) == 1 and all(
                e["sensor"] == "opcua" and e["src_ip"] == "127.0.0.1" for e in seen
            )

    asyncio.run(run())


def test_a_write_is_denied_and_changes_nothing():
    async def run():
        async with sensor() as (url, _, events, _, _):
            async with Client(url) as client:
                index = await client.get_namespace_index(NS)
                pump = client.get_node(ua.NodeId("Intake.Pump1Running", index))
                await fails(pump.write_value(False), ua.StatusCodes.BadUserAccessDenied)
                assert await pump.read_value() is True
                server_state = client.get_node(ua.NodeIds.Server_ServerStatus_State)
                await fails(
                    server_state.write_value(4, ua.VariantType.Int32),
                    ua.StatusCodes.BadUserAccessDenied,
                )
            (first, _) = [e for e in events() if e.get("operation") == "Write"]
            assert first["values"] == ["False"] and first["node_ids"][0].endswith(
                "s=Intake.Pump1Running"
            )
            assert (first["status"], first["results_bad"], first["item_status"]) == (
                "Good",
                1,
                "BadUserAccessDenied",
            )

    asyncio.run(run())


def test_what_would_change_the_server_is_not_supported():
    async def run():
        async with sensor() as (url, _, events, _, _):
            planted = ua.RegisteredServer()
            planted.ServerUri = "urn:planted"
            planted.ProductUri = "urn:planted"
            planted.ServerNames = [ua.LocalizedText("planted")]
            planted.DiscoveryUrls = ["opc.tcp://planted.example:4840"]
            planted.IsOnline = True
            client = Client(url)
            await client.connect_socket()
            await client.send_hello()
            await client.open_secure_channel()
            unsupported = ua.StatusCodes.BadServiceUnsupported
            await fails(client.uaclient.register_server(planted), unsupported)
            params = ua.RegisterServer2Parameters()
            params.Server = planted
            await fails(client.uaclient.register_server2(params), unsupported)
            await client.close_secure_channel()
            client.disconnect_socket()
            assert [s.ApplicationUri for s in await Client(url).connect_and_find_servers()] == [
                main.APPLICATION_URI
            ]
            async with Client(url) as client:
                item = ua.AddNodesItem()
                item.BrowseName = ua.QualifiedName("planted", 0)
                item.ParentNodeId = client.nodes.objects.nodeid
                await fails(client.uaclient.add_nodes([item]), unsupported)
                await fails(client.uaclient.delete_nodes(ua.DeleteNodesParameters()), unsupported)
                await fails(client.uaclient.add_references([ua.AddReferencesItem()]), unsupported)
                await fails(
                    client.uaclient.delete_references([ua.DeleteReferencesItem()]), unsupported
                )
                await fails(client.uaclient.call([ua.CallMethodRequest()]), unsupported)
                await fails(client.create_subscription(100, None), unsupported)
                await fails(client.uaclient.history_read(ua.HistoryReadParameters()), unsupported)
            done = {e["operation"]: e["status"] for e in events() if e["event"] == "opcua_request"}
            for name in ("RegisterServer", "RegisterServer2", "AddNodes", "DeleteNodes", "AddReferences",
                         "DeleteReferences", "Call", "CreateSubscription", "HistoryRead"):  # fmt: skip
                assert done[name] == "BadServiceUnsupported", name

    asyncio.run(run())


async def talk(port, *chunks, wait=2.0):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    answer = b""
    try:
        for chunk in chunks:
            writer.write(chunk)
            await writer.drain()
        async with asyncio.timeout(wait):
            while data := await reader.read(4096):
                answer += data
    except (TimeoutError, ConnectionError):
        pass
    writer.close()
    return answer


def test_a_message_is_judged_by_its_header_before_its_body_is_read():
    async def run():
        async with sensor() as (_, port, events, _, _):
            answer = await talk(port, b"HELF" + struct.pack("<I", 2**31))
            assert answer.startswith(b"ERRF")
            assert (await talk(port, b"GET / HTTP/1.1\r\n\r\n")).startswith(b"ERRF")
            assert (await talk(port, b"MSGF" + struct.pack("<I", 100))).startswith(
                b"ERRF"
            )  # before the Hello
            seen = events()
            assert [(e["event"], e.get("size")) for e in seen] == [
                ("rejected", 2**31),
                ("opcua_malformed", None),
                ("opcua_malformed", None),
            ]

    asyncio.run(run())


def test_a_slow_or_silent_visitor_is_let_go():
    async def run():
        limits = Limits()
        limits.header_seconds = limits.message_seconds = 0.2
        async with sensor(limits) as (_, port, events, front, _):
            await talk(port, b"HEL")
            await talk(port, b"HELF" + struct.pack("<I", 100) + b"\x00")
            assert [e["event"] for e in events()] == ["aborted", "aborted"]
            assert front.total == 0 and front.open == {}

    asyncio.run(run())


def test_connections_of_one_source_are_bounded_and_the_proxy_line_names_it():
    async def run():
        limits = Limits()
        limits.per_source = 2
        limits.header_seconds = 5
        async with sensor(limits, proxy=True) as (_, port, events, front, _):
            line = b"PROXY TCP6 2001:db8:1:2::%x 2001:db8::1 40000 4840\r\n"
            held = [await asyncio.open_connection("127.0.0.1", port) for _ in range(2)]
            for n, (_, writer) in enumerate(held):
                writer.write(line % n)
                await writer.drain()
            await asyncio.sleep(0.1)
            assert front.open == {"2001:db8:1:2::/64": 2}
            assert await talk(port, line % 9) == b""
            (rejected,) = events()
            assert (rejected["event"], rejected["src_ip"], rejected["src_port"]) == (
                "rejected", "2001:db8:1:2::9", 40000,
            )  # fmt: skip
            assert await talk(port, b"HELLO WITHOUT A PROXY LINE\r\n") == b""
            assert events()[-1]["event"] == "opcua_malformed"
            for _, writer in held:
                writer.close()

    asyncio.run(run())


def test_sessions_of_one_source_are_bounded():
    async def run():
        limits = Limits()
        limits.sessions_per_source = 1
        async with sensor(limits) as (url, _, _, _, _):
            async with Client(url):
                await fails(Client(url).connect(), ua.StatusCodes.BadTooManySessions)

    asyncio.run(run())


def test_the_log_keeps_the_first_requests_of_a_source_and_counts_the_rest():
    clock = [1000.0]
    budget = Budget(Rates(source_burst=3, source_per_second=1, important=2), clock=lambda: clock[0])
    out = io.BytesIO()
    log = Logger(None, {}, budget=budget, out=out)
    for _ in range(50):
        log.emit({"src_ip": "192.0.2.1", "operation": "GetEndpoints"})
    for _ in range(5):
        log.emit({"src_ip": "192.0.2.1", "operation": "Read"})
    log.emit({"src_ip": "192.0.2.1", "operation": "Write", "node_ids": ["i=1"], "values": ["x"]})
    log.flush(True)
    lines = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [e.get("operation") for e in lines[:-1]] == ["GetEndpoints"] * 3 + ["Read"] * 2
    summary = lines[-1]
    assert (summary["event"], summary["suppressed"]) == ("flood", 51)
    assert summary["suppressed_operations"] == ["GetEndpoints=47", "Read=3", "Write=1"]
    assert summary["suppressed_changes"] == ['Write node_ids=["i=1"] values=["x"]']


def test_past_the_guarantee_a_quiet_source_is_still_written():
    out = io.BytesIO()
    log = Logger(None, {}, budget=Budget(Rates(), clock=lambda: 1000.0), out=out)
    for _ in range(30):
        log.emit({"src_ip": "192.0.2.1", "operation": "Read", "node_ids": ["i=1"]})
    lines = [json.loads(line) for line in out.getvalue().splitlines()]
    assert len(lines) == 30 and all(e["node_ids"] == ["i=1"] for e in lines)


def test_a_full_table_counts_further_sources_by_network_and_a_day_has_a_budget():
    budget = Budget(
        Rates(sources=2, source_burst=1, total_burst=10, daily_bytes=300), clock=lambda: 1000.0
    )
    out = io.BytesIO()
    log = Logger(None, {}, budget=budget, out=out)
    for n in range(40):
        log.emit({"src_ip": f"198.51.100.{n}", "operation": "GetEndpoints"})
    log.flush(True)
    lines = [json.loads(line) for line in out.getvalue().splitlines()]
    assert len(budget.sources) <= 2 and len(budget.networks) <= 2
    assert any(e.get("src_net") == "198.51.100.0/24" for e in lines)
    assert any("daily log budget" in e.get("reason", "") for e in lines)
    assert source_key("::ffff:192.0.2.1") == "192.0.2.1"


def test_a_line_never_grows_past_its_limit():
    event = {"node_ids": ["x" * 200] * 500, "attribute_ids": [13] * 500}
    line = encode(event)
    assert len(line) <= MAX_LINE and json.loads(line)["shortened"]


def test_every_socket_byte_of_garbage_ends_in_one_bounded_event():
    async def run():
        async with sensor() as (_, port, events, front, _):
            hello = struct.pack("<3scI", b"HEL", b"F", 1000) + b"\xff" * 992
            for _ in range(5):
                await talk(port, hello)
            seen = events()
            assert seen and all(len(json.dumps(e)) <= MAX_LINE for e in seen)
            await asyncio.sleep(0.2)
            assert front.total == 0

    asyncio.run(run())


def test_a_small_server_keeps_its_bounds():
    async def run():
        async with sensor() as (url, _, events, front, _):
            async with Client(url) as client:
                ids = [ua.NodeId(ua.ObjectIds.Server_NamespaceArray)] * 101
                await fails(
                    client.uaclient.read_attributes(ids, ua.AttributeIds.Value),
                    ua.StatusCodes.BadTooManyOperations,
                )
                schema = [ua.NodeId(8252)] * 3  # a type dictionary of 340 KiB
                await fails(
                    client.uaclient.read_attributes(schema, ua.AttributeIds.Value),
                    ua.StatusCodes.BadResponseTooLarge,
                )
                (one,) = await client.uaclient.read_attributes(schema[:1], ua.AttributeIds.Value)
                assert one.StatusCode.is_good()
                browse = ua.BrowseParameters()
                browse.RequestedMaxReferencesPerNode = 1
                for _ in range(8):
                    description = ua.BrowseDescription()
                    description.NodeId = client.nodes.server.nodeid
                    description.ReferenceTypeId = ua.NodeId(ua.ObjectIds.References)
                    description.ResultMask = 63
                    browse.NodesToBrowse.append(description)
                results = await client.uaclient.browse(browse)
                assert sum(r.ContinuationPoint is not None for r in results) == 5
                limit = client.get_node(
                    ua.NodeId(
                        ua.ObjectIds.Server_ServerCapabilities_OperationLimits_MaxNodesPerRead
                    )
                )
                assert await limit.read_value() == 100
            assert {e["status"] for e in events() if e.get("operation") == "Read"} >= {
                "BadTooManyOperations", "BadResponseTooLarge", "Good",
            }  # fmt: skip

    asyncio.run(run())


def test_every_message_is_an_event_and_other_security_and_identities_are_refused():
    async def run():
        async with sensor() as (url, port, events, front, _):
            client = Client(url)
            client.set_user("operator")
            client.set_password("water1")
            await fails(client.connect(), ua.StatusCodes.BadIdentityTokenRejected)
            seen = events()
            assert [e.get("operation", e["event"]) for e in seen][:3] == [
                "hello",
                "OpenSecureChannel",
                "CreateSession",
            ]
            (sign_in,) = [e for e in seen if e.get("operation") == "ActivateSession"]
            assert (sign_in["username"], sign_in["password"], sign_in["status"]) == (
                "operator", "water1", "BadIdentityTokenRejected",
            )  # fmt: skip
            for _ in range(20):  # sessions end with their connection
                other = Client(url)
                await other.connect()
                other.disconnect_socket()
            await asyncio.sleep(0.5)
            server = next(iter([front.server]))
            assert len(server.iserver._external_sessions) == 0 and front.total == 0

    asyncio.run(run())


def test_nothing_is_read_without_a_session():
    async def run():
        async with sensor() as (url, _, events, _, _):
            client = Client(url)
            await client.connect_socket()
            await client.send_hello()
            await client.open_secure_channel()
            flow = ua.NodeId(ua.ObjectIds.Server_NamespaceArray)
            await fails(
                client.uaclient.read_attributes([flow], ua.AttributeIds.Value),
                ua.StatusCodes.BadUserAccessDenied,
            )
            client.disconnect_socket()
            (read,) = [e for e in events() if e.get("operation") == "Read"]
            assert read["status"] == "BadUserAccessDenied" and "results" not in read

    asyncio.run(run())


def test_a_larger_matrix_than_the_server_takes_is_refused():
    async def run():
        async with sensor() as (url, _, events, _, _):
            async with Client(url) as client:
                index = await client.get_namespace_index(NS)
                item = ua.WriteValue()
                item.NodeId = ua.NodeId("Intake.Pump1Running", index)
                item.AttributeId = ua.AttributeIds.Value
                item.Value = ua.DataValue(ua.Variant([[1] * 60, [2] * 60], ua.VariantType.Int32))
                params = ua.WriteParameters()
                params.NodesToWrite = [item]
                with pytest.raises(ua.UaStatusCodeError):
                    await client.uaclient.write(params)
            (write,) = [e for e in events() if e.get("operation") == "Write"]
            assert write["reason"] == "request not decoded" and write["status"] != "Good"

    asyncio.run(run())


def test_a_channel_with_security_is_refused():
    async def run():
        async with sensor() as (_, port, events, _, _):
            hello_body = struct.pack("<IIIIIi", 0, 65536, 65536, 0, 0, -1)
            hello = b"HELF" + struct.pack("<I", 8 + len(hello_body)) + hello_body
            uri = b"http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
            body = (
                struct.pack("<Ii", 0, len(uri))
                + uri
                + struct.pack("<iiII", -1, -1, 1, 1)
                + bytes(64)
            )
            answer = await talk(port, hello, b"OPNF" + struct.pack("<I", 8 + len(body)) + body)
            assert b"ERRF" in answer
            code = struct.unpack("<I", answer[answer.index(b"ERRF") + 8 :][:4])[0]
            assert code == ua.StatusCodes.BadSecurityPolicyRejected, ua.StatusCode(code).name
            refused = events()[-1]
            assert (refused["event"], refused["operation"]) == ("rejected", "OpenSecureChannel")

    asyncio.run(run())


@pytest.mark.parametrize(
    ("asked", "answered"),
    [
        ("opc.tcp://intake.example.org:4840/", "opc.tcp://intake.example.org:4840/"),
        ("opc.tcp://intake.example.org/any/path", "opc.tcp://intake.example.org/"),
        ("opc.tcp://1.1.1.1:4840", "opc.tcp://1.1.1.1:4840/"),
        ("opc.tcp://[2606:4700:4700::1111]:4840", "opc.tcp://[2606:4700:4700::1111]:4840/"),
        ("opc.tcp://intake.example.org:1234/", None),
        ("opc.tcp://someone@intake.example.org:4840/", None),
        ("http://intake.example.org:4840/", None),
        ("opc.tcp://shortname:4840/", None),
        ("opc.tcp://10.0.0.1:4840/", None),
        ("opc.tcp://127.1:4840/", None),
        ("opc.tcp://[fe80::1]:4840/", None),
        ("opc.tcp://[::::]:4840/", None),
        ("opc.tcp://" + "a." * 200 + "org:4840/", None),
        ("opc.tcp://intake.example.org:4840\n", None),
        ("", None),
    ],
)
def test_discovery_carries_the_clients_own_address_or_the_gateways_name(asked, answered):
    async def run():
        async with sensor() as (url, _, _, _, _):
            client = Client(url)
            await client.connect_socket()
            await client.send_hello()
            await client.open_secure_channel()
            params = ua.GetEndpointsParameters()
            params.EndpointUrl = asked
            (endpoint,) = await client.uaclient.get_endpoints(params)
            find = ua.FindServersParameters()
            find.EndpointUrl = asked
            (server,) = await client.uaclient.find_servers(find)
            expected = answered or main.ENDPOINT
            assert endpoint.EndpointUrl == expected
            assert endpoint.Server.DiscoveryUrls == server.DiscoveryUrls == [expected]
            client.disconnect_socket()

    asyncio.run(run())


def test_a_request_is_small_and_a_long_write_is_denied_without_reading_its_values():
    async def run():
        async with sensor() as (url, port, events, _, _):
            assert (await talk(port, b"HELF" + struct.pack("<I", 16 * 1024 + 1))).startswith(
                b"ERRF"
            )
            async with Client(url) as client:
                index = await client.get_namespace_index(NS)
                item = ua.WriteValue()
                item.NodeId = ua.NodeId("Intake.Pump1Running", index)
                item.AttributeId = ua.AttributeIds.Value
                item.Value = ua.DataValue(ua.Variant("x" * 100, ua.VariantType.String))
                params = ua.WriteParameters()
                params.NodesToWrite = [item] * 40
                codes = await client.uaclient.write(params)
                assert [c.value for c in codes] == [ua.StatusCodes.BadUserAccessDenied] * 40
            (write,) = [e for e in events() if e.get("operation") == "Write"]
            assert (write["items"], write["reason"], write["results_bad"]) == (
                40,
                "values not decoded",
                40,
            )

    asyncio.run(run())


def test_a_certificate_sent_without_security_is_not_read():
    async def run():
        async with sensor() as (url, _, events, _, _):
            client = Client(url)
            await client.connect_socket()
            await client.send_hello()
            client.uaclient.protocol._connection.security_policy.host_certificate = (
                b"not a certificate"
            )
            await client.open_secure_channel()
            client.disconnect_socket()
            await asyncio.sleep(0.1)
            assert [
                e.get("status") for e in events() if e.get("operation") == "OpenSecureChannel"
            ] == ["Good"]

    asyncio.run(run())


def test_a_source_that_asks_for_much_work_waits_and_others_do_not():
    front = Front(None, None, False)
    assert front._spend("192.0.2.1") == 0
    assert 4.5 < front._spend("192.0.2.1", 1.0) <= 5.0
    assert front._spend("192.0.2.2", 0.01) == 0

    async def run():
        async with sensor() as (url, _, _, front, _):
            async with Client(url, timeout=60) as client:
                # From here on any work at all is more than the share, however fast the machine.
                front.limits.burst, front.limits.share = 0.0, 0.001
                front.credit.clear()
                start = asyncio.get_running_loop().time()
                await client.nodes.server.get_children()
                await client.nodes.server.get_children()
                assert asyncio.get_running_loop().time() - start > 0.05
                assert min(c for c, _ in front.credit.values()) < 0
                front.limits.burst, front.limits.share = 0.5, 0.1
                front.credit.clear()

    asyncio.run(run())


def test_the_memory_of_shares_is_bounded():
    limits = Limits()
    limits.sources = 4
    front = Front(None, None, False, limits)
    for n in range(100):
        front._spend(f"198.51.100.{n}")
    assert len(front.credit) <= 5


def test_the_kernel_keeps_little_for_one_connection():
    async def run():
        async with sensor() as (_, _, _, front, _):
            seen = asyncio.get_running_loop().create_future()

            async def serve(reader, writer):
                seen.set_result(writer.get_extra_info("socket"))
                await front.serve(reader, writer)

            listener = await asyncio.start_server(serve, "127.0.0.1", 0, limit=4096)
            reader, writer = await asyncio.open_connection(*listener.sockets[0].getsockname()[:2])
            hello = struct.pack("<IIIIIi", 0, 65535, 65535, 0, 0, -1)  # no address named
            writer.write(b"HELF" + struct.pack("<I", 8 + len(hello)) + hello)
            await reader.readexactly(4)  # answered: the connection is set up and still open
            sock = await seen
            for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
                # The kernel reports twice what was asked for.
                assert sock.getsockopt(socket.SOL_SOCKET, option) <= 2 * 64 << 10
            # The size alone says little: an untouched socket starts small and the kernel lets
            # it grow to megabytes. SO_BUF_LOCK (72) says which sizes it may no longer change.
            assert sock.getsockopt(socket.SOL_SOCKET, 72) & 3 == 3
            writer.close()
            listener.close()

    asyncio.run(run())


def test_a_visitor_who_takes_no_answers_is_dropped_and_nothing_stays_behind():
    async def run():
        limits = Limits()
        limits.send_seconds = 0.3
        limits.idle_seconds = 1.0
        async with sensor(limits) as (url, port, events, front, _):
            writers = []
            relay = await take_nothing(port, writers)
            client = Client(relay, timeout=20)
            await client.connect()
            browse = ua.BrowseParameters()
            for _ in range(20):
                description = ua.BrowseDescription()
                description.NodeId = ua.NodeId(ua.ObjectIds.BaseObjectType)
                description.ReferenceTypeId = ua.NodeId(ua.ObjectIds.References)
                description.ResultMask = 63
                browse.NodesToBrowse.append(description)
            writers[0].pause()
            tasks = [asyncio.create_task(client.uaclient.browse(browse)) for _ in range(20)]
            for _ in range(60):
                await asyncio.sleep(0.1)
                if front.total == 0:
                    break
            assert front.total == 0 and front.open == {}
            assert any(e["event"] == "aborted" for e in events())
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            client.disconnect_socket()

    asyncio.run(run())


async def take_nothing(port, taps, address=None):
    """A relay whose reading from the sensor can be stopped."""

    async def handle(client_reader, client_writer):
        reader, writer = await asyncio.open_connection("127.0.0.1", port, limit=1024)
        writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        if address:
            writer.write(f"PROXY TCP4 {address} 192.0.2.1 40000 4840\r\n".encode())
        go = asyncio.Event()
        go.set()
        taps.append(SimpleNamespace(pause=go.clear))

        async def up():
            while data := await client_reader.read(65536):
                writer.write(data)

        async def down():
            while True:
                await go.wait()
                if not (data := await reader.read(1024)):
                    break
                client_writer.write(data)

        await asyncio.gather(up(), down(), return_exceptions=True)
        writer.close()
        client_writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return "opc.tcp://127.0.0.1:%d/" % server.sockets[0].getsockname()[1]


@asynccontextmanager
async def seen_as(port, address):
    """A way to the sensor on which a stock client has the given address, as behind the relay."""

    async def handle(client_reader, client_writer):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(f"PROXY TCP4 {address} 192.0.2.1 40000 4840\r\n".encode())

        async def pipe(source, sink):
            while data := await source.read(65536):
                sink.write(data)
                await sink.drain()
            sink.close()

        await asyncio.gather(
            pipe(client_reader, writer), pipe(reader, client_writer), return_exceptions=True
        )

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield "opc.tcp://127.0.0.1:%d/" % server.sockets[0].getsockname()[1]
    finally:
        server.close()


def large_browse(entries=100):
    params = ua.BrowseParameters()
    for _ in range(entries):
        description = ua.BrowseDescription()
        description.NodeId = ua.NodeId(ua.ObjectIds.BaseObjectType)
        description.ReferenceTypeId = ua.NodeId(ua.ObjectIds.References)
        description.ResultMask = 63
        params.NodesToBrowse.append(description)
    return params


def test_another_address_is_served_in_a_stock_clients_time_while_one_floods():
    async def run():
        async with (
            sensor(proxy=True) as (_, port, _, _, _),
            seen_as(port, "198.51.100.1") as flooding,
            seen_as(port, "192.0.2.77") as visiting,
        ):

            async def flood():
                async with Client(flooding, timeout=60) as client:
                    while True:
                        try:
                            await client.uaclient.browse(large_browse())
                        except ua.UaStatusCodeError:
                            pass

            floods = [asyncio.create_task(flood()) for _ in range(8)]
            await asyncio.sleep(1.0)
            for _ in range(3):
                async with Client(visiting) as client:  # its own default timeout
                    index = await client.get_namespace_index(NS)
                    node = client.get_node(ua.NodeId("Intake.RawWaterFlow", index))
                    assert await node.read_value() > 0
            for task in floods:
                task.cancel()
            await asyncio.gather(*floods, return_exceptions=True)

    asyncio.run(run())


def test_many_connections_that_read_nothing_leave_little_behind_and_are_dropped():
    async def run():
        limits = Limits()
        limits.send_seconds = 1.0
        limits.share, limits.burst = 100.0, 100.0  # the answers are the subject here
        limits.sessions, limits.sessions_per_source = 63, 8
        async with sensor(limits, proxy=True) as (_, port, _, front, _):
            clients, relays, sends = [], [], []
            for number in range(63):
                taps = []
                relay = await take_nothing(port, taps, f"198.51.{number // 8}.1")
                client = Client(relay, timeout=60)
                await client.connect()
                clients.append(client)
                relays.append(taps[0])
            for client, tap in zip(clients, relays, strict=True):
                tap.pause()
                sends += [
                    asyncio.create_task(client.uaclient.browse(large_browse(40))) for _ in range(6)
                ]
            most = 0
            for _ in range(300):
                await asyncio.sleep(0.1)
                held = sum(
                    p._transport.writer.transport.get_write_buffer_size() for p in front.processors
                )
                most = max(most, held)
                if front.total == 0:
                    break
            assert front.total == 0
            assert most < 63 * (MAX_RESPONSE + SEND_BUFFER)
            for task in sends:
                task.cancel()
            await asyncio.gather(*sends, return_exceptions=True)
            for client in clients:
                client.disconnect_socket()

    asyncio.run(run())


def test_the_librarys_wording_does_not_leave_the_server():
    async def run():
        async with sensor() as (url, port, _, _, _):
            hello = ua.Hello()
            hello.EndpointUrl = url
            frame = uatcp_to_binary(ua.MessageType.Hello, hello)
            answer = await talk(port, frame, frame)
            assert b"Hello" not in answer
            assert answer[answer.index(b"ERRF") :][4:8] == struct.pack("<I", 16)

    asyncio.run(run())


def test_the_flow_has_a_unit_and_a_range():
    async def run():
        async with sensor() as (url, _, _, _, _), Client(url) as client:
            index = await client.get_namespace_index(NS)
            flow = client.get_node(ua.NodeId("Intake.RawWaterFlow", index))
            found = {
                (await node.read_browse_name()).Name: await node.read_value()
                for node in await flow.get_properties()
            }
            assert found["EURange"].High == 800.0
            assert found["EngineeringUnits"].UnitId == 5067080

    asyncio.run(run())


def test_a_summary_names_who_tried_and_not_the_password():
    event = {"username": "operator", "password": "s3cret-value"}
    text = description("ActivateSession", event)
    assert "operator" in text and "s3cret-value" not in text


def test_a_visitor_who_stops_sending_and_never_reads_is_reset():
    async def run():
        limits = Limits()
        limits.send_seconds = 1.0
        async with sensor(limits) as (url, _, events, front, _):
            client = Client(url, timeout=20)
            await client.connect()
            transport = client.uaclient.protocol.transport
            transport.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
            transport.pause_reading()
            # An answer small enough to be handed to the kernel whole.
            task = asyncio.create_task(client.uaclient.browse(large_browse(10)))
            await asyncio.sleep(0.2)
            transport.write_eof()
            await asyncio.sleep(0.3)
            assert front.total == 1  # it counts for as long as its answer is kept
            await asyncio.sleep(1.5)
            assert front.total == 0 and front.open == {}
            assert [e["reason"] for e in events() if e["event"] == "aborted"] == [
                "answers not taken"
            ]
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            client.disconnect_socket()

    asyncio.run(run())
