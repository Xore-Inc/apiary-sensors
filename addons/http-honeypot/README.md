# sensor-http

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The web decoy `hp-http` (`http-honeypot`) as a swarm stack pinned to the
homeserver (`node.labels.sensor == true`), publishing host port 19081/tcp
(container 8080) in `mode: host`. From the VPS, portbridge forwards public
8081 there with a PROXY header, and Traefik reaches it through
`socat-hp-http`. The image is the GHCR build of the same source as the
Compose service (`addons/http-honeypot/images/http-honeypot`), pinned by digest
from the `image-digests` manifest of Containers run 46648028479 (`main`
3d3cbf94, the int-narrowing and CR/LF header fixes of APIARY-4215/#4217). The
`sensor-api-honeypot` stack runs the same image and is pinned to the same
digest; bump both together.

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a request through the VPS (public 8081, `portbridge` → `10.8.0.2:19081`)
  appears in `honeypot-v2` with a public `honeypot.src_ip`;
- from the LAN, `nmap -Pn -p 19081 <homeserver LAN address>` is
  `filtered`, and the guard's LOG/DROP counters for 19081 increase.
