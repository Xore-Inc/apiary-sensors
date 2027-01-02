# canarytokens

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The canarytokens platform from the Compose project `honeypot-canarytokens` as
a stack pinned to the homeserver (`node.hostname == supermicro`): `frontend`
(the token create/manage API the dashboard backend calls), `switchboard`
(the token channels), `http-router` (public token hits) and `adapter` (writes
`canarytokens.json` for Filebeat). The store is the `canarytokens-redis`
stack; the three Redis clients join its overlay and call it
`canarytokens-redis_redis`, so `hp-canarytokens-redis-relay` is out of the
path. The images are the GHCR builds of the Compose `build:` directories.

| Port | Service | Reached by |
|---|---|---|
| tcp 19426 | frontend :8082 | the dashboard backend (local bridge) |
| tcp 19427 | http-router :8083 | VPS `socat-hp-canarytokens` (Traefik) |
| udp 19354 | switchboard :5354 | VPS IPv6 53/udp bridge (APIARY-4779) |

All three are host-mode ports in the guard list
(`/etc/apiary/homeserver-swarm-host-ports.txt`): only the VPS hub on wg0 and
local bridges get through.

## The settings secret

The six per-deployment values the Compose project interpolated from its
`.env` are one external secret, `canarytokens_settings_vN`, with `KEY=VALUE`
lines: `CANARY_WG_PRIVATE_KEY_SEED`, `CANARY_PUBLIC_HOSTNAME`,
`CANARY_DNS_TOKEN_ZONE`, `CANARY_DNS_TOKEN_NS`, `CANARY_DNS_TOKEN_A`,
`CANARY_DNS_TOKEN_AAAA`. The entrypoint reads only those names, refuses to
start without a valid hostname and seed, and exports the settings the Compose
file derived from them (`CANARY_DOMAINS`, `CANARY_NXDOMAINS`,
`CANARY_PUBLIC_DOMAIN`, `APIARY_CANARY_*`). Values never enter git, a
command line or a log. Create it on the homeserver from the live `.env`,
unquoted, over stdin:

```bash
sudo grep -E '^CANARY_(WG_PRIVATE_KEY_SEED|PUBLIC_HOSTNAME|DNS_TOKEN_(ZONE|NS|A|AAAA))=' \
  /var/dockge/stacks/honeypot-canarytokens/.env \
  | sed -E 's/^([A-Z_]+)=["'\'']?([^"'\'']*)["'\'']?$/\1=\2/' \
  | docker secret create canarytokens_settings_v1 -
```

Rotate by creating `_v(N+1)` and changing the stack file. Changing the seed
invalidates every WireGuard token already issued.

## The kubeconfig channel

Kubeconfig tokens need a mutual-TLS listener of their own (switchboard, port
6443 in the container, 19643 on the node). It is off until the settings secret
carries `CANARY_KUBE_HOSTNAME`, a name that reaches the port forwarder without a
TLS-terminating proxy in between. The first name goes into new files; keep an
older name after a comma while files with it are still in place.

The forwarder rule must add the PROXY header (`:pp`): a connection without it is
closed. The public port is the stack's `APIARY_CANARY_KUBE_PORT`. The stack
reads `canarytokens_settings_v2`: create it (with or without the name) before
deploying this stack file. The backend
offers the type only when `CANARYTOKENS_KUBECONFIG` is set for it. To close the
channel, remove the forwarder rule first, then the name from the secret.

## Users and file owners

`frontend` and `switchboard` run as 65534 without capabilities (issue 8). The log folders already
belong to 65534 (APIARY's `init` stack). The uploads volume was written as root and changes its
owner once, after the new image digest is pinned and before the stack is deployed:

```bash
docker run --rm -v honeypot-canarytokens_canarytokens-uploads:/u busybox:1.38.0 chown -R 65534:65534 /u
```

Way back: the same command with `0:0`, then the previous revision (old image and old stack file
together: the older image keeps its Python in root's home and does not start as 65534).

## The output of frontend and switchboard

A line says what kind of request it was and how it ended. Memos, alert addresses, data sent
with a request or a visit, tokens and their keys are left out; so are addresses, and an error
is named by its class with the places in the code, without its message. Lines that
libraries report are replaced by a note. The records, the alerts and what the adapter writes
are not affected. `log_lines_patch.py` and `output_lines.py` in the image do this, and a
check in the image build runs both services with planted values and stops the build if one
of them is written. To read an error's message, reproduce it against a throwaway store.

## Check after a deploy

- all four tasks run on `supermicro`, `healthy`;
- a self-test token minted through the backend's create path
  (`scripts/canary-benchmark.py mint web`) fires through the VPS hub's
  route to 19427 and lands in `canary-selftest-v1-*` with the right
  source; then retire it;
- from the LAN, the three ports are not open;
- Arcane lists the stack and its sync is `success`.
