# sensor-sentrypeer

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The SIP and VoIP honeypot `hp-sentrypeer` (SentryPeer) as a swarm stack pinned
to the homeserver (`node.labels.sensor == true`). It publishes host port
5070 on both tcp and udp in `mode: host` (container 5060; SentryPeer's
listener is hardcoded to 5060). From the VPS, portbridge forwards public 5070
tcp and udp to `10.8.0.2:5070`, without a PROXY header (SIP has none).

The image is the GHCR build of the same source as the Compose service
(`addons/sentrypeer/images/sentrypeer`). The
SIP database is the existing Compose volume `honeypot-sentrypeer_sentrypeer-db`,
referenced as external, so the history carries over.

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a SIP OPTIONS request through the VPS (public 5070, tcp and udp) lands in
  `honeypot-v2` with a public `honeypot.src_ip`;
- from the LAN, `nmap -Pn -p 5070 <homeserver LAN address>` is `filtered`
  and the guard's LOG/DROP counters for 5070 increase.
