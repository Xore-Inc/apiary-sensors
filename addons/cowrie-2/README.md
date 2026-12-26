# sensor-cowrie-2

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

A second machine from the image of [`cowrie`](../cowrie/), for Telnet on public port 23. It is
**disabled**: CI checks it, nothing deploys it, and it claims no port.

What the machine is does not stand here. The installation describes it in a private folder, mounted
read-only as `COWRIE_DEVICE_DIR`; "Another machine from the same image" in cowrie's README lists the
files. Without the folder the service does not start.

Its events say `sensor: cowrie`, so every page and query of that sensor shows them. The persona
(`honeypot.asset_id: host-02`) tells the two machines apart.

## Before it goes live

1. The folders exist and belong to uid 2000: `logs/cowrie-2/lib-cowrie`, `state/honeyfs/cowrie-2`,
   `state/honeyfs/cowrie-2-share`. The private folder `state/cowrie-2` is readable for uid 2000 and
   for nobody else.
2. The enrichment worker with the source `cowrie-2` runs.
3. Port 23 leaves the first machine: `public` and `attribution` go from host port 19023 in cowrie's
   `addon.yaml`. Then `tools/apiary addon enable cowrie-2`. APIARY pins the new `platform.json` and
   takes over the guard row for 19223 and the Filebeat entry.
4. The stack runs and is `healthy`, the guard row is in force, and only then does the relay's rule for
   23 move to 19223 with a PROXY header.

The way back is the relay's rule: pointed at the first machine again, it takes the port over at once.

## Check after a deploy

- a sign-in from outside on port 23 appears in `honeypot-v2` with the visitor's address, `dst_port: 23`
  and `asset_id: host-02`;
- from the LAN, `nmap -Pn -p 19223 <homeserver LAN address>` is `filtered`.
