# sensor-sonicwall-sma

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The SonicWall SMA1000 decoy `hp-sonicwall-sma-honeypot` as a swarm stack
pinned to the homeserver (`node.labels.sensor == true`), publishing host port
8543/tcp (container 8443) in `mode: host`. From the VPS, portbridge forwards
public 8543 there with a PROXY header. The image is the GHCR build of the same
source as the Compose service
(`addons/sonicwall-sma-honeypot/images/sonicwall-sma-honeypot`).

The decoy's AMC relay still calls api-honeypot at `10.8.0.2:18083` (Compose).
From the overlay that call leaves through `docker_gwbridge` and the published
port, the same way it left the Compose bridge.

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a request through the VPS (public 8543, `portbridge` → `10.8.0.2:8543`)
  appears in `honeypot-v2` with a public `honeypot.src_ip`;
- a TCP connect from the overlay to `10.8.0.2:18083` still succeeds;
- from the LAN, `nmap -Pn -p 8543 <homeserver LAN address>` is
  `filtered`, and the guard's LOG/DROP counters for 8543 increase.
