# sensor-snare

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The web decoy `hp-snare` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing host port 19082/tcp (container
8080) in `mode: host`. The VPS reaches it through Traefik
(`www-portal`/`snare` hosts → `socat-hp-snare:8082` → `10.8.0.2:19082`).
The image is the GHCR build of `addons/snare/images/snare`; it bakes `PAGE_URL`, `TANNER=tanner` and `PORT=8080`, the
same values as the Compose build args.

Privilege gate (APIARY-3593 audit, 2026-11-08): Debian's stock setuid/setgid tools,
no file capability. Snare starts as root, removes its state files, and drops
to 65534 by `setuid()`/`setgid()`; it never execs a setuid tool. The stack
sets `no-new-privileges` per service, `read_only`, `cap_drop: ALL` plus the
measured SETUID and SETGID. It adds a TCP healthcheck on 8080 (Compose had
none).

## Pages

[`images/snare/build_persona.py`](images/snare/build_persona.py) writes the page store SNARE
serves: the portal page from `persona/index.html`, and the documents in `persona/well-known/`
at `/.well-known/<name>`. These documents are made up and only there to be read; a request for
one is recorded by tanner like any other request. `security.txt` gives its contact at
the portal's own public name, which the installation sets as `SNARE_PUBLIC_HOST` (host name
only, no scheme, port or path) for the job that runs the script. Without it, or with a value that
is not a public host name, `security.txt` is not served and the job's output says so. The live `snare-pages` volume is written by
the `snare-clone` job of APIARY's `honeypot-init` from the pinned commit of this repository, and
snare reads it when it starts.

## Tanner (option 1, Xore 2026-11-08)

Snare posts every request to `http://tanner:8090/event`. This stack owns the
attachable overlay `sensor-snare_decoy` (`10.200.29.0/24`). Since APIARY-4838 the
`tanner` service of the swarm stack `tanner` (addons/tanner) joins it as
an external network and answers there as `tanner`. Tanner never calls snare.

Snare follows the tanner group's pause policy (`NEVER` in
`scripts/honeypot-pause.sh`), so the stack is labelled `apiary.pause: never`
and `stackctl pause` refuses it.

