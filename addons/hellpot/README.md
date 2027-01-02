# sensor-hellpot

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The HTTP tarpit `hp-hellpot` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing host ports 8080/tcp and 8090/tcp in
`mode: host`. From the VPS, portbridge forwards public 8080 to 8080 (no PROXY
header: HellPot has none, and ip-enrichment-worker joins on portbridge's
connection log via the tunnel peer's source port), and Traefik reaches the
second listener 8090 through `socat-hp-hellpot` (APIARY-1908). The image is the GHCR
build of `addons/hellpot/images/hellpot`.

## Limits

The answer has no end, so it is bounded in three places:

| Where | What | Setting |
|---|---|---|
| in front, on the public server | bytes a second of one connection, connections of one visitor and of all | APIARY, `swarm/stacks/vps-portbridge/README.md`, "Limits for a slow answer" |
| on the homeserver, before the tunnel | bits a second of both doors together | APIARY, `ops/firewall/hosts/homeserver-uplink-share.txt` |
| here | connections of both doors together, 128 | `max_workers` in `images/hellpot/config.toml` |

The first two belong to the ports, not to this program, and stay when another
one takes its place.

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a request through the VPS (public 8080, `portbridge` → `10.8.0.2:8080`)
  appears in `honeypot-v2` with the prober's public `honeypot.src_ip`;
- containers on their own networks still reach `hp-keycloak:8080` and
  `hp-canarytokens-adapter:8090`;
- from the LAN, `nmap -Pn -p 8080,8090 <homeserver LAN address>` is
  `filtered`, and the guard's LOG/DROP counters for 8080,8090 increase.
