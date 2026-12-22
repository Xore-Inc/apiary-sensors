# sensor-citrix

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The Citrix ADC / NetScaler Gateway decoy `hp-citrix-honeypot` as a swarm stack
pinned to the homeserver (`node.labels.sensor == true`). It publishes host
port 443/tcp in `mode: host` (container 443). From the VPS, portbridge forwards
public 4443 to `10.8.0.2:443` with a PROXY header, as before.

The image is the GHCR build of the same source as the Compose service
(`addons/citrix-honeypot/images/citrix-honeypot`).

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a request through the VPS (public 4443, portbridge) lands in `honeypot-v2`
  with a public `honeypot.src_ip`;
- from the LAN, `nmap -Pn -p 443 <homeserver LAN address>` is `filtered`, and
  the guard's LOG/DROP counters for 443 increase.
