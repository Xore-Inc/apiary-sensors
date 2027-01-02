# sensor-mailoney

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The decoy `hp-mailoney` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing host port 25/tcp in `mode: host`.
The image is the GHCR build of `addons/mailoney/images/mailoney`.

Privilege gate (APIARY-3593 audit, 2026-11-08): the image keeps Debian's stock
setuid/setgid tools (`su`, `passwd`, `mount`, `chfn`, ...) and has no file
capability (`getcap -r` on the exported image). The running service never
execs them: the service runs with
`no-new-privileges`, which makes them inert, and works. The stack sets
`security_opt: [no-new-privileges:true]` per service (Arcane's stack deploy
carries it into the service spec), with `cap_drop: ALL`, `read_only` and the
image's non-root user.

## Events

`envelope` (`MAIL FROM`, `RCPT TO`, at most 1000 per session), `login`, `mail-body`,
`unknown-command` and `greeting`.

- Every `envelope` carries `greeting`, the name the client gave with `HELO` or `EHLO`
  (255 characters at most), empty when it had not greeted. A term query
  for `honeypot.greeting` with the value `""` finds the lines sent without a greeting.
- An `envelope` line with shell command substitution also carries `as_sent`, the line
  with its case kept (512 characters at most). `command` is lowercased, as before.
- A `greeting` event is a `HELO` or `EHLO` whose name no host can have, at most 5 per session.
- `unknown-command` is a line that is no SMTP command: at most 20 per session, 512
  characters each, with `after_message` saying whether a message came first. A password
  in such a line goes into `password`, as from AUTH.

Nothing a client sends is run, resolved or fetched, and the answer to the client is the
same with and without this logging.

## The login key file

`accounts.key` in the log directory on the host decides which logins are accepted. It is made at
the first start, mode 0600, owned by the container's user 65534, and never written again. If it
is there but cannot be read, or is shorter than 32 bytes or all zeros, every login is refused and
recorded as usual, and the container's output says `account key file ... logins are refused`.
Nothing has to be restarted once the file can be read again. Never delete or replace it to clear
the message: a new file accepts other logins.

## Check after a deploy

- the task runs on `supermicro`, `healthy`, with `NoNewPrivs: 1` in
  `/proc/<pid>/status`;
- an SMTP session through the VPS (public 25, `portbridge` → `10.8.0.2:25`) request through the VPS appears in `honeypot-v2` (same `/logs/enriched/` path and field paths) with the prober's public `honeypot.src_ip`, attributed by the ip_enrichment tunnel join (portbridge has no PROXY header on this port; host mode keeps the source port the join reads);
- from the LAN, `nmap -Pn` on the homeserver LAN address shows the port(s)
  `filtered`, and the guard's LOG/DROP counters increase.
