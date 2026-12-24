# sensor-mailoney

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The decoy `hp-mailoney` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing host port 25/tcp in `mode: host`.
The image is the GHCR build of `addons/mailoney/images/mailoney`.

Privilege gate (APIARY-3593 audit, 2026-11-08): the image keeps Debian's stock
setuid/setgid tools (`su`, `passwd`, `mount`, `chfn`, ...) and has no file
capability (`getcap -r` on the exported image). The running service never
execs them: the live Compose container already runs with
`no-new-privileges`, which makes them inert, and works. The stack sets
`security_opt: [no-new-privileges:true]` per service (Arcane's stack deploy
carries it into the service spec), with `cap_drop: ALL`, `read_only` and the
image's non-root user.

## Events

`envelope` (`MAIL FROM`, `RCPT TO`), `login`, `mail-body` and `unknown-command`,
a line that is no SMTP command: at most 20 per session, 512 characters each,
with `after_message` saying whether a message came first. A password in such a
line goes into `password`, as from AUTH. The answer to the client is the same
with and without this logging.

## Check after a deploy

- the task runs on `supermicro`, `healthy`, with `NoNewPrivs: 1` in
  `/proc/<pid>/status`;
- an SMTP session through the VPS (public 25, `portbridge` → `10.8.0.2:25`) request through the VPS appears in `honeypot-v2` (same `/logs/enriched/` path and field paths) with the prober's public `honeypot.src_ip`, attributed by the ip_enrichment tunnel join (portbridge has no PROXY header on this port; host mode keeps the source port the join reads);
- from the LAN, `nmap -Pn` on the homeserver LAN address shows the port(s)
  `filtered`, and the guard's LOG/DROP counters increase.
