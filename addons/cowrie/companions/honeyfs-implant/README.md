# honeyfs-implant

`hp-honeyfs-implant` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing 19428/tcp in `mode: host`. The
backend calls it as `HONEYFS_IMPLANT_URL=http://10.8.0.2:19428` to plant
dashboard-created credentials into cowrie's live honeyfs; the implant then
sets `.implant-pending` in cowrie's `var/lib/cowrie`, which fails cowrie's
healthcheck so a fresh `sensor-cowrie` task re-merges honeyfs. The two share
the host directories `/opt/stacks/apiary/state/honeyfs/cowrie` and
`/opt/stacks/apiary/logs/cowrie/lib-cowrie` and nothing else.

The image is the GHCR build of `addons/cowrie/images/honeyfs-implant`.
No token is configured (as on the Compose service before the move); the guard
keeps 19428 to the WireGuard hub and local Docker bridges.

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- from the backend container, `GET http://10.8.0.2:19428/healthz` answers
  200;
- a test credential provisioned and deleted through the backend
  (`POST /api/v1/credentials`, then delete) lands in and leaves the honeyfs
  directory, `.implant-pending` appears, and `sensor-cowrie` gets a fresh
  healthy task;
- cowrie events keep arriving in `honeypot-v2` (`honeypot.sensor: cowrie`);
- from the LAN, `nmap -Pn -p 19428` against the homeserver LAN address is
  `filtered`.
