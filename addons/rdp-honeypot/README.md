# sensor-rdp

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The RDP decoy `hp-rdp-honeypot` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing host port 3389/tcp in `mode: host`.
From the VPS, portbridge forwards public 3389 there with a PROXY header. The
image is the GHCR build of `addons/rdp-honeypot/images/rdp-honeypot`. RDP to the libvirt guests is routed, never
DNATed, so the guard does not touch it (APIARY-3769).

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- an RDP connection request through the VPS (public 3389, `portbridge` →
  `10.8.0.2:3389`) appears in `honeypot-v2` with the prober's public
  `honeypot.src_ip`;
- from the LAN, `nmap -Pn -p 3389 <homeserver LAN address>` is
  `filtered`, and the guard's LOG/DROP counters for 3389 increase.
