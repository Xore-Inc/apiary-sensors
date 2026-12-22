# sensor-cisco-asa

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The Cisco ASA WebVPN and IKE decoy `hp-cisco-asa-honeypot` as a swarm stack
pinned to the homeserver (`node.labels.sensor == true`). It publishes host
ports 8443/tcp (WebVPN, container 8443) and 500/udp (IKE, container 500) in
`mode: host`. From the VPS, portbridge forwards public 8443 (TCP, PROXY
header) and public 500/udp (plain UDP relay) to `10.8.0.2`.

The image is the GHCR build of the same source as the Compose service
(`addons/cisco-asa-honeypot/images/cisco-asa-honeypot`). Re-pinned to sha256:2e16822b (`sha-f3b56b2`, APIARY-3983: escaped quotes and
custom credential headers redacted before the event is written).
Re-pinned to sha256:7b799d02 (`sha-435300f`, APIARY-4150: X-Anyconnect-Platform kept
in events, credentials still redacted).

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a request through the VPS (public 8443, portbridge) and a UDP IKE probe
  through the VPS (public 500) land in `honeypot-v2` with a public
  `honeypot.src_ip` on the TCP side;
- from the LAN, `nmap -Pn -p 8443 <homeserver LAN address>` is `filtered`,
  and the guard's LOG/DROP counters for 8443 increase.
