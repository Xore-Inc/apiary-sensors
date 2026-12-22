# sensor-conpot-guardian

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The Conpot Guardian AST persona `hp-conpot-guardian` as a swarm stack pinned
to the homeserver (`node.labels.sensor == true`), publishing host port
10001/tcp in `mode: host`. From the VPS, portbridge forwards public 10001
there with a PROXY header. The image is the GHCR build of the same source as
the Compose service (`addons/conpot/images/conpot`). The other Conpot personas stay on Compose for now.

`/usr/bin/python3.12` in the image has the file capability
`cap_net_bind_service=ep`. Xore accepted it on 2026-11-06: the task's bounding
set is `NET_BIND_SERVICE` only, so exec cannot gain more than the service is
granted.

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a Guardian AST request through the VPS (public 10001, `portbridge` →
  `10.8.0.2:10001`) appears in `honeypot-v2` with a public
  `honeypot.src_ip`;
- from the LAN, `nmap -Pn -p 10001 <homeserver LAN address>` is
  `filtered`, and the guard's LOG/DROP counters for 10001 increase.
