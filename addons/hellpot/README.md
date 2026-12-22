# sensor-hellpot

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The HTTP tarpit `hp-hellpot` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing host ports 8080/tcp and 8090/tcp in
`mode: host`. From the VPS, portbridge forwards public 8080 to 8080 (no PROXY
header: HellPot has none, and ip-enrichment-worker joins on portbridge's
connection log via the tunnel peer's source port), and Traefik reaches the
second listener 8090 through `socat-hp-hellpot` (APIARY-1908). The image is the GHCR
build of `addons/hellpot/images/hellpot`.

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a request through the VPS (public 8080, `portbridge` → `10.8.0.2:8080`)
  appears in `honeypot-v2` with the prober's public `honeypot.src_ip`;
- containers on their own networks still reach `hp-keycloak:8080` and
  `hp-canarytokens-adapter:8090`;
- from the LAN, `nmap -Pn -p 8080,8090 <homeserver LAN address>` is
  `filtered`, and the guard's LOG/DROP counters for 8080,8090 increase.
