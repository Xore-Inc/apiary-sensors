# sensor-conpot

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The base Conpot persona `hp-conpot` (template `s7_200`) as a swarm stack pinned
to the homeserver (`node.labels.sensor == true`), publishing in `mode: host`
the same host ports Compose bound on `10.8.0.2`: 102, 502 and 44818/tcp, and
623, 47808 and 19161/udp (container 161). From the VPS, portbridge forwards
public 102/502/44818 there with a PROXY header (the image's gevent shim parses
it) and 161/623/47808 udp without one; the rules don't change. The image is the
GHCR build of the same source as the Compose service
(`addons/conpot/images/conpot`), like the five persona
stacks.

This was the last Compose sensor without a recorded exception. It was held
because its ports are low or shared (APIARY-3769); since APIARY-3805 the guard drops only
DNATed flows, so listing these ports no longer touches container-to-container
traffic, and no other service on the homeserver binds them.

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- an S7comm or Modbus request through the VPS (public 102/502) appears in
  `honeypot-v2` (`log.file.path` ending in `enriched/conpot.json`) with the
  prober's public address in `honeypot.src_ip`;
- from the LAN, `nmap -Pn -sS -p 102,502,44818` and
  `nmap -Pn -sU -p 623,47808,19161` against the homeserver LAN address show
  `filtered` / `open|filtered`, and the guard's LOG/DROP counters for those
  ports increase.
