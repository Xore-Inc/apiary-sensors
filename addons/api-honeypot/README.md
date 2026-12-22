# sensor-api-honeypot

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The API/cloud decoy `hp-api-honeypot` as a swarm stack pinned to the
homeserver (`node.labels.sensor == true`), publishing host port 18083/tcp
(container 8080) in `mode: host`. From the VPS, portbridge forwards public 8888
there with a PROXY header. The image is the same GHCR build as `sensor-http`
(`addons/http-honeypot/images/http-honeypot`, digest `a44e608b…`), so both decoys
run one artifact. `http-honeypot` already runs as `sensor-http`.

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a request through the VPS (public 8888, `portbridge` → `10.8.0.2:18083`)
  appears in `honeypot-v2` with the prober's public `honeypot.src_ip`;
- the sonicwall-sma task's AMC relay hop still connects to
  `10.8.0.2:18083` (from the task's network namespace);
- from the LAN, `nmap -Pn -p 18083 <homeserver LAN address>` is
  `filtered`, and the guard's LOG/DROP counters for 18083 increase.
