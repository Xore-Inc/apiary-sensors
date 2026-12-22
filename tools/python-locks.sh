#!/usr/bin/env bash
# python-locks.sh: the hash-pinned lock each Python image installs.
#
#   tools/python-locks.sh          check: every lock matches its requirements.txt
#   tools/python-locks.sh --write  regenerate the locks after a requirements.txt change
#
# requirements.X.txt stays the file people and Dependabot edit: the top-level
# pins. requirements.X.lock next to it is `uv pip compile --generate-hashes`
# output: every package the image installs, transitive ones included, each
# with the sha256 of every distribution of that version. The Dockerfile
# installs the lock with `uv pip install --require-hashes`, so an image build
# can neither pick up a new transitive release nor a tampered file.
#
# Regenerating keeps the versions already in the lock (uv reads the output
# file as its preferences); only what requirements.txt changed moves. To move
# a transitive package on purpose (a CVE fix), run
#   uv pip compile ... --upgrade-package NAME
# with the flags below, or delete its lines from the lock and --write.
#
# The check regenerates each lock into a scratch copy and compares the
# package lines, not the header, so a different uv patch version does not
# turn it red. It needs uv and network access to the package indexes.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# A requirements file (requirements.X.txt -> requirements.X.lock), then extra resolver flags.
# The images run Python 3.15 unless the entry says otherwise.
locks=(
  "addons/cowrie/images/cowrie/requirements.cowrie.txt --python-version 3.13"
  "addons/elasticpot/images/elasticpot/requirements.elasticpot.txt"
  "addons/tanner/images/tanner/requirements.tanner.txt"
  "addons/snare/images/snare/requirements.snare.txt --no-annotate"
  "addons/mailoney/images/mailoney/requirements.mailoney.txt"
)

mode=check
case "${1:-}" in
  "") ;;
  --write) mode="write" ;;
  *)
    echo "usage: $0 [--write]" >&2
    exit 2
    ;;
esac

if ! command -v uv >/dev/null 2>&1; then
  echo "python-locks: uv not found" >&2
  exit 2
fi
echo "python-locks: $(uv --version), ${#locks[@]} locks, mode $mode"

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

compile() { # requirements out [extra flags...]
  local req=$1 out=$2
  shift 2
  local py=(--python-version 3.15)
  case " $* " in *" --python-version "*) py=() ;; esac
  uv pip compile "$req" \
    --quiet \
    --generate-hashes \
    --emit-index-url \
    "${py[@]}" \
    --python-platform x86_64-unknown-linux-gnu \
    --custom-compile-command "tools/python-locks.sh --write" \
    "$@" \
    --output-file "$out"
}

packages() { grep -vE '^[[:space:]]*#' "$1" | grep -v '^[[:space:]]*$'; }

drift=0
for entry in "${locks[@]}"; do
  read -r -a parts <<<"$entry"
  target=${parts[0]}
  extra=("${parts[@]:1}")
  req=$target
  lock="${target%.txt}.lock"
  if [ "$mode" = write ]; then
    compile "$req" "$lock" "${extra[@]}"
    echo "wrote $lock"
    continue
  fi
  if [ ! -f "$lock" ]; then
    echo "python-locks: $lock is missing (run tools/python-locks.sh --write)" >&2
    drift=1
    continue
  fi
  tmp="$scratch/${lock//\//_}"
  cp "$lock" "$tmp"
  compile "$req" "$tmp" "${extra[@]}"
  if ! diff -u <(packages "$lock") <(packages "$tmp") >"$scratch/diff"; then
    echo "python-locks: $lock does not match $req:" >&2
    cat "$scratch/diff" >&2
    drift=1
  else
    echo "ok $lock"
  fi
done

if [ "$drift" -ne 0 ]; then
  echo "python-locks: regenerate with tools/python-locks.sh --write and commit the locks" >&2
  exit 1
fi
