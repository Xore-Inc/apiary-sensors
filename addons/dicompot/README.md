# sensor-dicompot

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The DICOM decoy `hp-dicompot` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing 11112/tcp in `mode: host`. The
image is the GHCR build of the same source as the Compose service
(`addons/dicompot/images/dicompot`).

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a request through the VPS (`portbridge` → `10.8.0.2:11112`) appears in
  `honeypot-v2` with a public `source.ip`, not `10.8.0.1`;
- from the LAN, `nmap -Pn -p 11112 <homeserver LAN address>` is
  `filtered`, with an `apiary-swarm-host:` line in the kernel log.
