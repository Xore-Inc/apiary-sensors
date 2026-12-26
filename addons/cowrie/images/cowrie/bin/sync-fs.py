#!/usr/bin/env python3
"""Sync a honeyfs overlay into Cowrie's fake-filesystem index (fs.pickle).

Cowrie decides what `ls` shows from fs.pickle, and what `cat` returns from the
honeyfs directory. Dropping files into honeyfs alone is not enough — the path
must also exist in fs.pickle, with A_REALFILE pointing at the honeyfs file.

This script walks the honeyfs overlay and, for every directory and file, makes
sure a matching node exists in fs.pickle (creating parents as needed), fixes the
file size, and sets A_REALFILE so the real content is served. Existing nodes are
updated in place; nothing is deleted.

If fs.pickle does not exist yet (fresh clone, cowrie has never run), the script
bootstraps a minimal root node and writes a new pickle file.

All files that come with the image carry one date, CTIME. With the image's own
copy as third argument, a file the installation added keeps the date it has.

A command that only has a stored answer (txtcmds) is found by its bare name when
its file is in the tree. With the txtcmds folder as fourth argument every such
command, and every one of PROGRAMS, gets one.

Usage:  sync-fs.py <fs.pickle> <honeyfs-dir> [<honeyfs-dist-dir> [<txtcmds-dir>]]
"""

import os
import pickle
import sys
import time
import zlib

# fs.pickle node layout (from Cowrie src/cowrie/shell/fs.py)
A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_LINK, T_DIR, T_FILE = 0, 1, 2

CTIME = time.mktime((2024, 6, 30, 3, 12, 0, 0, 0, 0))


def owners(honeyfs):
    """Home directory -> (uid, gid), from the overlay's own passwd."""
    found = {"/opt/nexusai-inference": (1000, 1000)}
    try:
        with open(os.path.join(honeyfs, "etc", "passwd"), encoding="utf-8") as fh:
            rows = [line.rstrip("\n").split(":") for line in fh]
    except FileNotFoundError:
        rows = []
    for row in rows:
        if len(row) == 7 and row[5].startswith("/home/"):
            found[row[5]] = (int(row[2]), int(row[3]))
    return found


OWNERS = {}


def owner_for(path):
    """The account whose home the path is in; root for the rest."""
    parts = path.split("/")
    return OWNERS.get("/".join(parts[:3]), (0, 0))


def mode_for(name, is_dir):
    if is_dir:
        return 0o40755
    if name in ("shadow",):
        return 0o100640
    if name in (".env", "authorized_keys", "id_rsa") or name.endswith(".key"):
        return 0o100600
    if name == ".bash_history":
        return 0o100600
    return 0o100644


def find_child(node, name):
    for child in node[A_CONTENTS]:
        if child[A_NAME] == name:
            return child
    return None


def ensure(root, path, is_dir, size, realfile, when=CTIME):
    """Ensure a node exists at `path`; return it."""
    parts = [p for p in path.split("/") if p]
    node = root
    acc = ""
    for i, name in enumerate(parts):
        acc += "/" + name
        last = i == len(parts) - 1
        child = find_child(node, name)
        make_dir = is_dir or not last
        if child is None:
            uid, gid = owner_for(acc)
            child = [
                name,
                T_DIR if make_dir else T_FILE,
                uid,
                gid,
                4096 if make_dir else size,
                mode_for(name, make_dir),
                when if last else CTIME,
                [] if make_dir else None,
                None,
                None if make_dir else realfile,
            ]
            node[A_CONTENTS].append(child)
        elif last and not is_dir:
            child[A_TYPE] = T_FILE
            child[A_SIZE] = size
            child[A_REALFILE] = realfile
        if last and when != CTIME:
            child[A_CTIME] = when
        node = child
    return node


def bootstrap_root():
    """Return a minimal fs.pickle root node (cowrie root directory)."""
    return [
        "/",  # A_NAME
        T_DIR,  # A_TYPE
        0,  # A_UID
        0,  # A_GID
        4096,  # A_SIZE
        0o40755,  # A_MODE
        CTIME,  # A_CTIME
        [],  # A_CONTENTS
        None,  # A_TARGET
        None,  # A_REALFILE
    ]


def seed_cpu_frequency(honeyfs):
    """Create a coherent 128-thread EPYC cpufreq tree before indexing honeyfs."""
    for cpu in range(128):
        base = os.path.join(honeyfs, "sys", "devices", "system", "cpu", f"cpu{cpu}", "cpufreq")
        os.makedirs(base, exist_ok=True)
        values = {
            "scaling_cur_freq": str(2245000 + (cpu % 16) * 12500),
            "cpuinfo_cur_freq": str(2245000 + (cpu % 16) * 12500),
            "scaling_min_freq": "1500000",
            "scaling_max_freq": "2250000",
            "cpuinfo_min_freq": "1500000",
            "cpuinfo_max_freq": "2250000",
            "scaling_governor": "schedutil",
            "scaling_available_governors": "conservative ondemand userspace powersave performance schedutil",
        }
        for name, value in values.items():
            with open(os.path.join(base, name), "w", encoding="ascii") as fh:
                fh.write(value + "\n")


# The programs of server_commands.py.
PROGRAMS = (
    "usr/bin/docker",
    "usr/bin/hostnamectl",
    "usr/bin/killall",
    "usr/bin/pgrep",
    "usr/bin/pkill",
    "usr/bin/systemctl",
    "usr/sbin/ip",
)


def add_programs(root, txtcmds):
    """An executable file for every command that has an answer but no file."""
    paths = set(PROGRAMS)
    for folder in ("bin", "sbin", "usr/bin", "usr/sbin"):
        if os.path.isdir(os.path.join(txtcmds, folder)):
            names = os.listdir(os.path.join(txtcmds, folder))
            paths.update(f"usr/{folder.removeprefix('usr/')}/{name}" for name in names)
    for path in sorted(paths):
        node = root
        for part in path.split("/"):
            node = node and find_child(node, part)
        if node is None:
            size = 14_000 + zlib.crc32(path.encode()) % 190_000
            ensure(root, "/" + path, False, size, None)[A_MODE] = 0o100755


def main():
    if len(sys.argv) not in (3, 4, 5):
        sys.exit("usage: sync-fs.py <fs.pickle> <honeyfs-dir> [<honeyfs-dist-dir> [<txtcmds-dir>]]")
    fs_path, honeyfs = sys.argv[1], os.path.abspath(sys.argv[2])
    server = not os.environ.get("COWRIE_DEVICE_DIR")  # else another machine, see entrypoint.sh
    if server:
        seed_cpu_frequency(honeyfs)
    OWNERS.update(owners(honeyfs))
    dist = sys.argv[3] if len(sys.argv) > 3 else None

    def date_of(vpath):
        """A file's own date if the installation added it; /sys and /proc are ours."""
        if not server:
            node = root
            for part in vpath.strip("/").split("/"):
                node = node and find_child(node, part)
            if node:
                return CTIME  # which leaves the date the tree gives it
            if dist is not None and os.path.lexists(dist + vpath):
                return os.path.getmtime(dist + vpath)  # the copy is as old as this start
        generated = vpath.startswith(("/sys/", "/proc/"))
        if dist is None or generated or os.path.lexists(dist + vpath):
            return CTIME
        return os.path.getmtime(honeyfs + vpath)

    # Load existing pickle or bootstrap a fresh root if the file doesn't exist yet.
    if os.path.exists(fs_path):
        with open(fs_path, "rb") as fh:
            root = pickle.load(fh)  # noqa: S301 - cowrie's own fs.pickle from this image build
        if root[A_CONTENTS] is None:
            root[A_CONTENTS] = []
        # Back up the original once.
        backup = fs_path + ".orig"
        if not os.path.exists(backup):
            with open(backup, "wb") as fh:
                pickle.dump(root, fh)
    else:
        print(f"sync-fs: {fs_path} not found — bootstrapping a new root node")
        os.makedirs(os.path.dirname(fs_path), exist_ok=True)
        root = bootstrap_root()

    added = 0
    for dirpath, dirnames, filenames in os.walk(honeyfs):
        # cowrie opens what stands here, so a link would show a file of the container.
        for name in [x for x in (*dirnames, *filenames) if os.path.islink(f"{dirpath}/{x}")]:
            print(f"sync-fs: left out the link {dirpath}/{name}", file=sys.stderr)
            (dirnames if name in dirnames else filenames).remove(name)
        rel = "/" + os.path.relpath(dirpath, honeyfs).replace(os.sep, "/")
        if rel == "/.":
            rel = "/"
        for d in sorted(dirnames):
            vpath = rel.rstrip("/") + "/" + d
            ensure(root, vpath, True, 4096, None, date_of(vpath))
        for f in sorted(filenames):
            full = os.path.join(dirpath, f)
            vpath = rel.rstrip("/") + "/" + f
            realfile = os.path.join(honeyfs, os.path.relpath(full, honeyfs))
            ensure(root, vpath, False, os.path.getsize(full), realfile, date_of(vpath))
            added += 1

    if len(sys.argv) > 4 and server:
        add_programs(root, sys.argv[4])

    with open(fs_path, "wb") as fh:
        pickle.dump(root, fh)
    print(f"sync-fs: merged {added} honeyfs files into {fs_path}")


if __name__ == "__main__":
    main()
