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
  closed and their number is bounded.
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
'''

PATCHES = [
    (CHANNEL, "import json\nimport random\n", "import json\nimport os\nimport random\n"),
    (
        CHANNEL,
        "from twisted.application.internet import SSLServer\n",
        "from twisted.application.internet import StreamServerEndpointService\n"
        "from twisted.application.service import MultiService\n"
        "from twisted.internet.endpoints import TCP4ServerEndpoint\n"
        "from twisted.protocols.haproxy import proxyEndpoint\n"
        "from twisted.protocols.policies import ThrottlingFactory, TimeoutFactory\n"
        "from twisted.protocols.tls import TLSMemoryBIOFactory\n",
    ),
    (CHANNEL, "MAX_STORED_BYTES = 1 * 2**20\n", HELPERS),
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
        '            log.warn(\n'
        '                "No token for {tf} | Cert: {f}".format(tf=trigger["tf"], f=trigger["f"])\n'
        '            )\n',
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
        "            ThrottlingFactory(TimeoutFactory(tls, 30), maxConnectionCount=200),\n"
        "        )\n",
    ),
    (
        CHANNEL,
        '                cert = get_certificate(redis_key)\n'
        '                log.debug("cert found")\n',
        '                cert = get_certificate(redis_key)\n'
        '                if redis_key == server_cert_redis_key and not apiary_cert_matches(\n'
        '                    cert["c"]\n'
        '                ):\n'
        '                    # The public name changed: a new certificate under the same CA.\n'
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
        '        username = "kubernetes-admin"\n'
        '        cluster_name = "kubernetes"\n',
    ),
    (
        KUBECONFIG,
        "            username=username,\n"
        "            ip=self.server_endpoint_ip,\n",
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
        sys.exit(f"kube_channel_patch: expected exactly 1 match, found {count} in {target} for {old[:60]!r}")
    texts[target] = text.replace(old, new, 1)
for target, text in texts.items():
    compile(text, str(target), "exec")
    target.write_text(text)
