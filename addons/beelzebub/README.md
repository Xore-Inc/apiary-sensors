# sensor-beelzebub

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The adaptive SSH, LDAP and HTTP decoy `hp-beelzebub` as a swarm stack pinned to
the homeserver (`node.labels.sensor == true`). Same image (GHCR, pinned by digest
from the `image-digests` manifest of the Containers run on main `40cb3fa6`) and
the same environment as the Compose service in
`arcane/home/honeypot-beelzebub/compose.yml`. That file stays as the rollback copy
on the `legacy` profile.

## Port remap (decided 2026-11-30, Xore approved)

CAPE holds `127.0.0.1:8000`, and a wildcard host-mode bind cannot share the
port, so every beelzebub port moves. The VPS portbridge maps each public port to
the new homeserver port. The container keeps the ports its configuration binds.

| service | public (VPS) | homeserver (new) | container |
|---|---|---|---|
| SSH | 2200/tcp | 19220 | 2200 |
| LDAP | 389/tcp | 19389 | 389 |
| HTTP | 8000/tcp | 19800 | 8000 |
| HTTP (health port) | 8880/tcp | 19880 | 8880 |

These four are plain rules on the VPS (no `:pp`): beelzebub cannot parse the
PROXY header. Source attribution stays on the via_port join. The new ports are
in `ops/firewall/hosts/homeserver-swarm-host-ports.txt`. The same mapping is in
`vps/docker-compose.yml` (RULES).
