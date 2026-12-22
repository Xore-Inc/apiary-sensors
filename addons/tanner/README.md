# tanner

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The TANNER group as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`): `tanner` (the analysis server snare posts every
request to), `tanner_api`, `tanner_web` (19091 in `mode: host`, behind the VPS
`edge-tanner` socat) and `tanner_phpox` (the PHP sandbox). Images are the GHCR
builds of `arcane/home/honeypot-tanner/tanner/{tanner,phpox}`.

| Overlay | Subnet | Members |
|---|---|---|
| `tanner_local` | `10.200.45.0/24` | tanner, tanner_api, tanner_web (outbound for the rfi emulator, APIARY-540) |
| `tanner_phpox` | `10.200.46.0/24`, internal | tanner, tanner_phpox (APIARY-4629) |
| `tanner_sandbox` | `10.200.47.0/24`, internal, attachable | tanner and the Compose `hp-tanner-docker` (alias `tanner_docker`) |
| `sensor-snare_decoy` (external) | `10.200.29.0/24` | snare, tanner (answers as `tanner`) |
| `tanner-redis_store` (external) | `10.200.36.0/24` | the tanner-redis stack (alias `tanner_redis`), tanner, tanner_api, tanner_web |

`config.yaml` is the swarm config `tanner_config_vN` from
`configs/config.yaml`. Keep it equal to
`addons/tanner/images/tanner/config.yaml` (the legacy rollback
copy binds that one), and bump `N` when it changes.

**What stays Compose:** `tanner_docker` (`hp-tanner-docker`), the disposable
nested Docker daemon the Docker-backed emulators use. It is `privileged`,
which Swarm can't express. It stays the one running service of the Arcane
project `honeypot-tanner`, whose sync is files-only (`redeployPolicy: never`,
APIARY-3891), and is deployed with an explicit Arcane deploy of that project. It
joins `tanner_sandbox` from its compose file;
`apiary-overlay-attach` starts it if dockerd's own start fails before the swarm
is up (APIARY-3837, APIARY-4892).

The other Compose services (`tanner`, `tanner_api`, `tanner_web`,
`tanner_phpox`, `tanner_redis_relay`) are `legacy` rollback copies: a plain
`up` doesn't start them.

## Check after a deploy

- four tasks run on `supermicro`, `healthy`;
- from the `tanner` task, `tanner_redis`, `tanner_phpox` and
  `tanner_docker` resolve and answer;
- a snare request through the VPS is analysed by tanner (a new session in
  the tanner log and in `honeypot-v2`, same field paths as before);
- `tanner_web` answers through `edge-tanner`;
- from the LAN, `nmap -Pn -p 19091` against the homeserver LAN address is
  `filtered`.
