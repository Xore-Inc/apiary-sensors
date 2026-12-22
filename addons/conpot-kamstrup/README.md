# sensor-conpot-kamstrup

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The Conpot Kamstrup 382 smart meter persona `hp-conpot-kamstrup` as a swarm stack pinned
to the homeserver (`node.labels.sensor == true`), publishing host port(s)
1025/50100/tcp in `mode: host`. From the VPS, portbridge forwards public 1025/50100
there with a PROXY header. The image is the GHCR build of the same source as
the Compose service (`addons/conpot/images/conpot`). The base `hp-conpot` runs as the `sensor-conpot` stack (APIARY-3593, APIARY-3587 phase A).

`/usr/bin/python3.12` in the image has the file capability
`cap_net_bind_service=ep`. Xore accepted it on 2026-11-06: the task's bounding
set is `NET_BIND_SERVICE` only, so exec cannot gain more than the service is
granted.

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a Kamstrup 382 smart meter request through the VPS (public 1025/50100, `portbridge`
  `:pp`) appears in `honeypot-v2` with a public
  `honeypot.src_ip`;
- from the LAN, `nmap -Pn -p 1025,50100 <homeserver LAN address>` is
  `filtered`, and the guard's LOG/DROP counters for 1025/50100 increase.
