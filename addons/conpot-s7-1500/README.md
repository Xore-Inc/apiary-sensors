# sensor-conpot-s7-1500

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The Conpot Siemens S7-1500 persona `hp-conpot-s7-1500` as a swarm stack pinned
to the homeserver (`node.labels.sensor == true`), publishing host port(s)
2102/2502/tcp in `mode: host`. From the VPS, portbridge forwards public 2102/2502
there with a PROXY header. The image is the GHCR build of the same source as
the Compose service (`addons/conpot/images/conpot`). The base `hp-conpot` runs as the `sensor-conpot` stack (APIARY-3593, APIARY-3587 phase A).

`/usr/bin/python3.12` in the image has the file capability
`cap_net_bind_service=ep`. Xore accepted it on 2026-11-06: the task's bounding
set is `NET_BIND_SERVICE` only, so exec cannot gain more than the service is
granted.

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a Siemens S7-1500 request through the VPS (public 2102/2502, `portbridge`
  `:pp`) appears in `honeypot-v2` with a public
  `honeypot.src_ip`;
- from the LAN, `nmap -Pn -p 2102,2502 <homeserver LAN address>` is
  `filtered`, and the guard's LOG/DROP counters for 2102/2502 increase.
