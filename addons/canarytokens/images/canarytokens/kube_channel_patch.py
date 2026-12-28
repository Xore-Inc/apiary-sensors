"""Build-time patch: the kubeconfig token's mutual-TLS channel (APIARY#4476).

Upstream writes its own listen address into every kubeconfig and certificate
and reads the peer address off the socket. Here the channel sits behind a port
forwarder, so:

- `APIARY_CANARY_KUBE_HOST` is the public name (comma separated: the first goes
  into new files, every name is in the server certificate) and
  `APIARY_CANARY_KUBE_PORT` the public port. Without a name nothing listens
  and no file is generated.
- The server certificate names only those names (and the in-cluster service
  names), and is issued again under the same CA when the names change. The
  client certificate names no address.
- The forwarder's PROXY header gives the client address. Idle connections are
  closed, none lasts longer than a minute, and their number is bounded, for one
  address too.
- The handshake makes the hit, once per connection; user agent and path are added
  when a request brings them. A request that is not HTTP gets the 400 answer.
- A file uses the names a fresh cluster uses, and no certificate fingerprint
  is written to the output.

Exact-match replace, same convention as webhook_ssrf_allowlist_patch.py: the
build fails if upstream's text changed.
"""

import pathlib
import sys

CHANNEL = pathlib.Path("/srv/canarytokens/channel_input_mtls.py")
KUBECONFIG = pathlib.Path("/srv/canarytokens/kubeconfig.py")

HELPERS = '''MAX_STORED_BYTES = 1 * 2**20
# Seconds a hit waits for the request after the handshake, and the bytes of the
# user agent and of the path it takes from there.
HIT_WAIT = 3
MAX_DETAIL = 2048
# Connections at once, of those from one address (one IPv6 /64), and the seconds
# one may last.
CONNECTIONS = 200
PER_SOURCE = 16
LONGEST = 60

SERVICE_NAMES = (
    "kubernetes",
    "kubernetes.default",
    "kubernetes.default.svc",
    "kubernetes.default.svc.cluster",
    "kubernetes.svc.cluster.local",
)


def apiary_kube_names() -> list:
    """The public names of this channel, the one written into new files first."""
    raw = os.environ.get("APIARY_CANARY_KUBE_HOST", "")
    return [name.strip() for name in raw.split(",") if name.strip()]


def apiary_cert_matches(cert_pem: bytes) -> bool:
    """Whether a stored server certificate names exactly the configured names."""
    san = (
        x509.load_pem_x509_certificate(cert_pem)
        .extensions.get_extension_for_class(x509.SubjectAlternativeName)
        .value
    )
    names = set(san.get_values_for_type(x509.DNSName)) - set(SERVICE_NAMES)
    return names == set(apiary_kube_names()) and not san.get_values_for_type(
        x509.IPAddress
    )


def apiary_text(value: bytes) -> str:
    """What a client sent, short and without control characters."""
    text = value[:MAX_DETAIL].decode("utf-8", "replace")
    return "".join(c if c.isprintable() else "." for c in text)


def apiary_source(host: str) -> str:
    try:
        ip = ip_address(host)
    except ValueError:
        return host
    ip = getattr(ip, "ipv4_mapped", None) or ip  # ::ffff:192.0.2.7 is 192.0.2.7
    return str(ip_network((ip, 64), strict=False)) if ip.version == 6 else str(ip)


class Shared(ProtocolWrapper):
    """A connection with an end, and with a place among those of its address.

    The address is known once the PROXY header is read: with the first bytes after
    it, or a second later when none come."""

    source = None
    full = False

    def makeConnection(self, transport):
        from twisted.internet import reactor

        ProtocolWrapper.makeConnection(self, transport)
        self.timers = [
            reactor.callLater(LONGEST, self.abortConnection),
            reactor.callLater(1, self.enter),
        ]

    def enter(self):
        if self.source is None:
            self.source = apiary_source(getattr(self.getPeer(), "host", ""))
            self.factory.sources[self.source] += 1
            if self.factory.sources[self.source] > PER_SOURCE:
                self.full = True
                self.abortConnection()

    def dataReceived(self, data):
        self.enter()
        if not self.full:
            ProtocolWrapper.dataReceived(self, data)

    def connectionLost(self, reason):
        for timer in self.timers:
            if timer.active():
                timer.cancel()
        if self.source is not None:
            self.factory.sources[self.source] -= 1
            if not self.factory.sources[self.source]:
                del self.factory.sources[self.source]
        ProtocolWrapper.connectionLost(self, reason)


class SharedFactory(WrappingFactory):
    protocol = Shared

    def __init__(self, wrapped):
        WrappingFactory.__init__(self, wrapped)
        self.sources = Counter()
'''

# What upstream does with a request, and what this channel does.
REQUEST_OLD = """        client = self.transport.getPeer()

        req_uri = self.lines[0].split(b" ")[1]

        headers = {
            line.split(b":")[0]: line.split(b":")[1].strip()
            for line in self.lines[2:-1]
        }
        user_agent = headers.get(b"User-Agent", "Unknown")

        try:
            peer_certificate = Certificate.peerFromTransport(self.transport)
            f = peer_certificate.digest()
            self.sendLine(b"HTTP/1.1 401 Unauthorized")
            self.sendLine(self.headers())
            self.sendLine(b"")
            self.transport.write(json.dumps(self.bodies["unauthorized"]).encode())
            self.transport.loseConnection()
            self.chirp(
                {
                    "f": f,
                    "tf": f.replace(b":", b"")[:25].lower(),
                    "ip": client.host,
                    "useragent": user_agent,
                    "location": req_uri.split(b"?")[0],
                }
            )

        except CertificateError as e:
            log.error(f"CertificateError Exception: {e}")
            self.sendLine(b"HTTP/1.1 403 Forbidden")
            self.sendLine(self.headers())
            self.sendLine(b"")
            response = self.bodies["forbidden"]
            response["message"] = response["message"].format(req_uri.split("?")[0])
            self.transport.write(json.dumps(response).encode())
            self.transport.loseConnection()
        except Exception as e:
            log.error(f"Exception send_response: {e}")
            self.sendLine(b"HTTP/1.1 400 Bad Request")
            self.sendLine(self.headers())
            self.sendLine(b"")
            self.transport.write(json.dumps(self.bodies["bad"]).encode())
            self.transport.loseConnection()

"""
REQUEST_NEW = """        request = self.lines[0].split(b" ")
        headers = [line.partition(b":") for line in self.lines[1:-1]]
        if len(request) == 3 and all(name and colon for name, colon, _ in headers):
            agents = [v.strip() for n, _, v in headers if n.lower() == b"user-agent"]
            location = request[1].split(b"?")[0]
            self.answer(b"HTTP/1.1 401 Unauthorized", self.bodies["unauthorized"])
            self.hit(agents[0] if agents else b"Unknown", location)
        else:
            self.answer(b"HTTP/1.1 400 Bad Request", self.bodies["bad"])
            self.hit()

"""

HIT_OLD = """        self.last_hit = datetime.utcnow()

    def lineReceived("""
HIT_NEW = '''        self.due = None

    def handshakeCompleted(self):
        """A certificate of this CA is a use of its file. What the request says is
        added when it comes within HIT_WAIT seconds; the hit does not depend on it."""
        from twisted.internet import reactor

        self.client = self.transport.getPeer().host
        self.digest = Certificate.peerFromTransport(self.transport).digest()
        self.due = reactor.callLater(HIT_WAIT, self.hit)

    def hit(self, user_agent=b"Unknown", location=b""):
        """Record the use of the certificate, once per connection."""
        if self.due is None:
            return
        due, self.due = self.due, None
        if due.active():
            due.cancel()
        try:
            self.chirp(
                {
                    "f": self.digest,
                    "tf": self.digest.replace(b":", b"")[:25].lower(),
                    "ip": self.client,
                    "useragent": apiary_text(user_agent),
                    "location": apiary_text(location),
                }
            )
        except (NoCanarydropFound, NoCanarytokenFound):
            pass  # chirp has logged it
        except Exception as e:
            log.error(f"A hit could not be recorded: {type(e).__name__}")

    def connectionLost(self, reason=None):
        self.hit()

    def answer(self, status, body):
        self.sendLine(status)
        self.sendLine(self.headers())
        self.sendLine(b"")
        self.transport.write(json.dumps(body).encode())
        self.transport.loseConnection()

    def lineReceived('''

PATCHES = [
    (
        CHANNEL,
        "import json\nimport random\n",
        "import json\nimport os\nimport random\nfrom collections import Counter\n",
    ),
    (
        CHANNEL,
        "from ipaddress import IPv4Address\n",
        "from ipaddress import IPv4Address, ip_address, ip_network\n",
    ),
    (
        CHANNEL,
        "from twisted.application.internet import SSLServer\n",
        "from zope.interface import implementer\n\n"
        "from twisted.application.internet import StreamServerEndpointService\n"
        "from twisted.application.service import MultiService\n"
        "from twisted.internet.endpoints import TCP4ServerEndpoint\n"
        "from twisted.internet.interfaces import IHandshakeListener\n"
        "from twisted.protocols.haproxy import proxyEndpoint\n"
        "from twisted.protocols.policies import (\n"
        "    ProtocolWrapper,\n"
        "    ThrottlingFactory,\n"
        "    TimeoutFactory,\n"
        "    WrappingFactory,\n"
        ")\n"
        "from twisted.protocols.tls import TLSMemoryBIOFactory\n",
    ),
    (CHANNEL, "MAX_STORED_BYTES = 1 * 2**20\n", HELPERS),
    (
        CHANNEL,
        "class mTLS(basic.LineReceiver):\n",
        "@implementer(IHandshakeListener)\nclass mTLS(basic.LineReceiver):\n",
    ),
    (CHANNEL, HIT_OLD, HIT_NEW),
    (CHANNEL, REQUEST_OLD, REQUEST_NEW),
    (
        CHANNEL,
        "        if ip:\n"
        "            san_entries = [\n"
        "                x509.IPAddress(IPv4Address(str(ip))),\n",
        "        if is_server_cert:\n"
        "            san_entries = [\n"
        "                *(x509.DNSName(name) for name in apiary_kube_names()),\n",
    ),
    (
        CHANNEL,
        "            log.warn(\n"
        '                "No token for {tf} | Cert: {f}".format(tf=trigger["tf"], f=trigger["f"])\n'
        "            )\n",
        '            log.warn("No token for a presented certificate")\n',
    ),
    (
        CHANNEL,
        "        from canarytokens import kubeconfig\n\n",
        "        from canarytokens import kubeconfig\n\n"
        "        if not apiary_kube_names():\n"
        "            # Not configured: nothing listens and no certificate is made.\n"
        "            self.service = MultiService()\n"
        "            return\n\n",
    ),
    (
        CHANNEL,
        "        self.service = SSLServer(\n"
        "            self.port,\n"
        "            factory,\n"
        "            self._get_ssl_context(\n"
        "                client_ca_redis_key=self.client_ca_redis_key,\n"
        "                server_ca_redis_key=self.server_ca_redis_key,\n"
        "                server_cert_redis_key=self.server_cert_redis_key,\n"
        "                ip=self.ip,\n"
        "            ),\n"
        "        )\n",
        "        context = self._get_ssl_context(\n"
        "            client_ca_redis_key=self.client_ca_redis_key,\n"
        "            server_ca_redis_key=self.server_ca_redis_key,\n"
        "            server_cert_redis_key=self.server_cert_redis_key,\n"
        "            ip=self.ip,\n"
        "        )\n"
        "        tls = TLSMemoryBIOFactory(context, False, factory)\n"
        "        from twisted.internet import reactor\n"
        "\n"
        "        self.service = StreamServerEndpointService(\n"
        "            proxyEndpoint(TCP4ServerEndpoint(reactor, self.port)),\n"
        "            ThrottlingFactory(\n"
        "                TimeoutFactory(SharedFactory(tls), 30),\n"
        "                maxConnectionCount=CONNECTIONS,\n"
        "            ),\n"
        "        )\n",
    ),
    (
        CHANNEL,
        "                cert = get_certificate(redis_key)\n"
        '                log.debug("cert found")\n',
        "                cert = get_certificate(redis_key)\n"
        "                if redis_key == server_cert_redis_key and not apiary_cert_matches(\n"
        '                    cert["c"]\n'
        "                ):\n"
        "                    # The public name changed: a new certificate under the same CA.\n"
        '                    raise LookupError("the server certificate names another address")\n'
        '                log.debug("cert found")\n',
    ),
    (KUBECONFIG, "import copy\nimport random\n", "import copy\nimport os\nimport random\n"),
    (
        KUBECONFIG,
        "from canarytokens.channel_input_mtls import mTLS\n"
        "from canarytokens.queries import get_certificate, get_kc_endpoint\n",
        "from canarytokens.channel_input_mtls import apiary_kube_names, mTLS\n"
        "from canarytokens.queries import get_certificate\n",
    ),
    (
        KUBECONFIG,
        "        username = self._get_random_username()\n"
        '        cluster_name = "k8s-prod-cluster"\n',
        '        username = "kubernetes-admin"\n        cluster_name = "kubernetes"\n',
    ),
    (
        KUBECONFIG,
        "            username=username,\n            ip=self.server_endpoint_ip,\n",
        "            username=username,\n",
    ),
    (
        KUBECONFIG,
        "    server_endpoint_ip, server_endpoint_port = get_kc_endpoint()\n"
        "    if server_endpoint_ip is None:\n",
        '    server_endpoint_ip = next(iter(apiary_kube_names()), "")\n'
        '    server_endpoint_port = os.environ.get("APIARY_CANARY_KUBE_PORT", "")\n'
        "    if not server_endpoint_ip or not server_endpoint_port:\n",
    ),
]

texts = {}
for target, old, new in PATCHES:
    text = texts.get(target) or target.read_text()
    count = text.count(old)
    if count != 1:
        sys.exit(
            f"kube_channel_patch: expected exactly 1 match, found {count} in {target} for {old[:60]!r}"
        )
    texts[target] = text.replace(old, new, 1)
for target, text in texts.items():
    compile(text, str(target), "exec")
    target.write_text(text)
