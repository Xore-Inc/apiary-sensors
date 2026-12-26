# sensor-cowrie

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The decoy `hp-cowrie` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing host ports 19022/tcp (SSH, container 2222) and 19023/tcp (Telnet, container 2223) in `mode: host`.
19122/tcp and 19123/tcp are the same two services for connections that start with a PROXY v1 header
(containers 2224 and 2225); no portbridge rule uses them yet.
The image is the GHCR build of `addons/cowrie/images/cowrie`.

Privilege gate (APIARY-3593 audit, 2026-11-08): the image keeps Debian's stock
setuid/setgid tools (`su`, `passwd`, `mount`, `chfn`, ...) and has no file
capability (`getcap -r` on the exported image). The running service never
execs them: the service runs with
`no-new-privileges`, which makes them inert, and works. The stack sets
`security_opt: [no-new-privileges:true]` per service (Arcane's stack deploy
carries it into the service spec), with `cap_drop: ALL`, `read_only` and the
image's non-root user.

`cowrie.cfg` and `userdb.txt` come from the image (byte-identical to the
repository files). The DMI identity files are
swarm configs: `configs/dmi_*` are copies of
`addons/cowrie/images/cowrie/fakefs/sys/class/dmi/id/*`; when those
change, update the copies and bump the `_vN` names. `hp-honeyfs-implant`
(its own stack) writes the shared honeyfs and marker
paths; an implant marker fails the healthcheck and swarm replaces the task,
which re-merges honeyfs on start (the job autoheal did under Compose).

Logins: `auth_class = AccountList` accepts one password per account from
`/opt/stacks/apiary/logs/cowrie/lib-cowrie/accounts.txt` (`user:password` lines, mode 0600, uid
2000). A missing file is generated once at random; an edit applies to the next login without a
restart. The file is private to the installation, never commit it. An installation can add accounts
by rules of its own in `login_policy.py` next to it, a file that must belong to root; see
`account_auth.py`. Every account also exists in the decoy's own `/etc/passwd` and `/home`
(`account_files.py`, run at start and for an account added later).

## Another machine from the same image

By default the image plays the server of this repository. With `COWRIE_DEVICE_DIR` it plays another
machine, described by a folder that belongs to the installation and not to this public repository:

| in the folder | what it is |
|---|---|
| `fs.pickle.dist` | the file tree in cowrie's format: names, owners, sizes, dates, links |
| `honeyfs.dist/` | contents of files, with `etc/passwd`, `etc/group` and `etc/shadow` |
| `txtcmds.dist/` | stored answers of commands |

Its settings are a `cowrie.cfg` mounted at `/cowrie/cowrie-git/cowrie.cfg`, which wins over the
image's own. For a small device with BusyBox (`device.py`) set in `[shell]`: `small_device = true`,
`login_shell`, `busybox_version`, `arch`, `hardware_platform`, `kernel_version` and `boot_time` (when it
started, in seconds since 1970). A command then exists only if its file is in the tree.

[`cowrie-2`](../cowrie-2/) is the add-on for such a second machine.

## What the events say

`cowrie.session.closed` carries `end_reason`, the first cause that applies:

| value | meaning |
|---|---|
| `client` | the visitor closed the connection |
| `finished` | the shell or command had ended: `exit`, end of input, command done |
| `idle` | no input for the idle time |
| `limit` | a fixed limit: time to sign in, an hour in total, tries, amount of data |
| `protocol` | the connection did not speak SSH or Telnet and was dropped |
| `restart` | the decoy was shutting down |

After sign-in only silence ends a session (`idle_patch.py`): everything a visitor sends starts the
timer again, for up to an hour.

`cowrie.session.file_download` means that a file arrived. An answer without data, a redirect the
command does not follow, and a download the decoy did not start (request limit per host, blocked
address) are `cowrie.session.file_download.failed`, with the cause in `error`.

## Check after a deploy

- the task runs on `supermicro`, `healthy`, with `NoNewPrivs: 1` in
  `/proc/<pid>/status`;
- an SSH and a Telnet session through the VPS (public 22/23, `portbridge` → `10.8.0.2:19022/19023`) request through the VPS appears in `honeypot-v2` (same `/logs/enriched/` path and field paths) with the prober's public `honeypot.src_ip`, attributed by the ip_enrichment tunnel join (portbridge has no PROXY header on this port; host mode keeps the source port the join reads);
- from the LAN, `nmap -Pn` on the homeserver LAN address shows the port(s)
  `filtered`, and the guard's LOG/DROP counters increase.
