#!/usr/bin/env python3
"""Believe a PROXY header only from the relay.

An endpoint written as `haproxy:...` takes the visitor's address from the header, so whoever can
open that port can name any address. With RELAY_PEER set, such an endpoint closes a connection
from every other address before it reads a byte. Without it nothing changes.

Applied at image build time, like the other patches here. Every anchor must match exactly once.
"""

from pathlib import Path

TARGET = Path("/cowrie/cowrie-git/src/cowrie/core/utils.py")
FUNCTION = "def create_endpoint_services(reactor, parent, listen_endpoints, factory):\n"
SERVICE = (
    "        endpoint = endpoints.serverFromString(reactor, listen_endpoint)\n"
    "\n"
    "        service = internet.StreamServerEndpointService(endpoint, factory)\n"
)
EDITS = [
    (
        FUNCTION,
        '''class RelayFactory(HAProxyWrappingFactory):
    """APIARY: a PROXY header counts only from RELAY_PEER (relay_peer_patch.py)"""

    def buildProtocol(self, addr):
        peer = os.environ.get("RELAY_PEER", "")
        if peer and addr.host != peer:
            log.msg(f"relay port: closed a connection from {addr.host}")
            return None
        return super().buildProtocol(addr)


'''
        + FUNCTION,
    ),
    (
        SERVICE,
        "        inner = listen_endpoint.removeprefix('haproxy:')\n"
        "        endpoint = endpoints.serverFromString(reactor, inner)\n"
        "        served = factory if inner == listen_endpoint else RelayFactory(factory)\n"
        "\n"
        "        service = internet.StreamServerEndpointService(endpoint, served)\n",
    ),
]
IMPORTS = (
    "import os  # noqa: E402\n\n"
    "from twisted.protocols.haproxy._wrapper import HAProxyWrappingFactory  # noqa: E402\n"
    "from twisted.python import log  # noqa: E402\n\n\n"
)


def apply_patch(target: Path) -> str:
    text = target.read_text()
    for old, new in EDITS:
        found = text.count(old)
        if found != 1:
            raise SystemExit(
                f"relay_peer_patch: expected 1 match in {target}, found {found}: {old!r}"
            )
        text = text.replace(old, new)
    text = text.replace("class RelayFactory(", IMPORTS + "class RelayFactory(", 1)
    compile(text, str(target), "exec")
    target.write_text(text)
    return f"relay_peer_patch: patched {target}"


if __name__ == "__main__":
    print(apply_patch(TARGET))
