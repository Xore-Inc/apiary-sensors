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
| on the homeserver, before the tunnel | bits a second of both doors together | APIARY, `ops/firewall/home-uplink-share.sh` |
| here | connections of both doors together, 150 to 1000 | `MAX_WORKERS` in `/settings/limits` |

The first two belong to the ports, not to this program, and stay when another
one takes its place. The numbers are private: they are never in this repository.

`/settings` is a directory of the homeserver and must exist before a deploy:

```bash
sudo install -d -m 0700 -o 65534 -g 65534 /opt/stacks/apiary/state/hellpot
sudo install -m 0400 -o 65534 -g 65534 limits /opt/stacks/apiary/state/hellpot/limits
```

The second line is optional. Without a number the sensor says so at its start, makes
one of its own within the lower quarter of the range and keeps it in `/settings/own`.

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a request through the VPS (public 8080, `portbridge` → `10.8.0.2:8080`)
  appears in `honeypot-v2` with the prober's public `honeypot.src_ip`;
- containers on their own networks still reach `hp-keycloak:8080` and
  `hp-canarytokens-adapter:8090`;
- from the LAN, `nmap -Pn -p 8080,8090 <homeserver LAN address>` is
  `filtered`, and the guard's LOG/DROP counters for 8080,8090 increase.
