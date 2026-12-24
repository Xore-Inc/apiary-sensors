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
| `sensor-snare_decoy` (external) | `10.200.29.0/24` | snare, tanner (answers as `tanner`) |
| `tanner-redis_store` (external) | `10.200.36.0/24` | the tanner-redis stack (alias `tanner_redis`), tanner, tanner_api, tanner_web |

`config.yaml` is the swarm config `tanner_config_vN` from
`configs/config.yaml`. Keep it equal to
`addons/tanner/images/tanner/config.yaml` (the image build's copy), and bump `N` when it changes.

The containers of the Docker-backed emulators run in a small VM on the same host
([`ops/emulator-vm`](https://github.com/Xore-Inc/APIARY/blob/main/ops/emulator-vm/README.md));
`tanner` mounts the directory with its engine socket. Install the VM before the stack.

## Check after a deploy

- four tasks run on `supermicro`, `healthy`;
- from the `tanner` task, `tanner_redis` and `tanner_phpox` resolve and answer,
  and so does the engine socket;
- a snare request through the VPS is analysed by tanner (a new session in
  the tanner log and in `honeypot-v2`, same field paths as before);
- `tanner_web` answers through `edge-tanner`;
- from the LAN, `nmap -Pn -p 19091` against the homeserver LAN address is
  `filtered`.
