# sensor-dns-honeypot

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The DNS reflection bait `hp-dns-honeypot` as a swarm stack pinned to the
homeserver (`node.labels.sensor == true`). Same image (GHCR, pinned by digest from
the `image-digests` manifest of the Containers run on main `40cb3fa6`) and the same
environment as the Compose service in `arcane/home/honeypot-dns-honeypot/compose.yml`.
That file stays as the rollback copy on the `legacy` profile.

## Port remap (decided 2026-11-30, Xore approved)

The LAN resolver (Technitium) holds port 53 on the homeserver LAN address, which blocks a host-mode
bind on 53. The stack publishes udp `19053` and the container keeps listening on 53,
so the sensor's own port and healthcheck are unchanged.

| service | public (VPS) | homeserver (new) | container |
|---|---|---|---|
| DNS | 53/udp | 19053/udp | 53 |

The VPS portbridge rule is `udp:53:10.8.0.2:19053` (no `:pp`, DNS has no PROXY
header). Source attribution: the backend join compares the logged port (53) with
the dialled port (19053) through `topology::portbridge_host_port` (EXPOSURE). The
backend change must be live before the cutover, or the join loses the source.

## EDNS profile in events

Each query event says whether the request had an EDNS record (`edns`: `absent`, `present` or
`malformed`; `edns_schema` versions the meaning). For a well-formed record it also has
`edns_version`, `edns_do`, `edns_udp_size` (a size class), `edns_options` (option codes only,
never values) and `edns_profile`, the same as one string for counting. The profile describes the
DNS software that sent the query on this hop. Relays change it and unrelated clients share
defaults, so it does not identify a sender.
