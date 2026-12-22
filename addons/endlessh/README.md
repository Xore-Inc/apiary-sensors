# sensor-endlessh

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The endlessh SSH tarpit `hp-endlessh` as a swarm stack pinned to the
homeserver (`node.labels.sensor == true`), publishing host port 19024/tcp
(container 2222) in `mode: host`; portbridge forwards public 2022 there. The
image is the GHCR build of the same source as the Compose service
(`addons/endlessh/images/endlessh-honeypot`).

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a request through the VPS (public 2022, `portbridge` → `10.8.0.2:19024`) appears in
  `honeypot-v2` with a public `source.ip`, not `10.8.0.1`;
- from the LAN, `nmap -Pn -p 19024 <homeserver LAN address>` is
  `filtered`, with an `apiary-swarm-host:` line in the kernel log.
