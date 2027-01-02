#!/bin/sh
# Start the sensor with this installation's own connection limit.
#
# MAX_WORKERS=number in /settings/limits, 150 to 1000: connections at the same time,
# for both doors together and per address. It is private. Without a usable one the
# first start draws a number from the lower quarter of the range and keeps it in
# /settings/own, so there is always a limit and not the same one everywhere.
set -eu
dir=${SETTINGS_DIR:-/settings}
min=150
max=1000

limit_in() {
  [ -r "$1" ] || return 0
  sed -n 's/#.*//; s/^[[:space:]]*MAX_WORKERS[[:space:]]*=[[:space:]]*\([0-9]\{1,6\}\)[[:space:]]*$/\1/p' "$1" |
    awk -v min="$min" -v max="$max" '$1 >= min && $1 <= max { n = $1 + 0 } END { if (n) print n }'
}

n=$(limit_in "$dir/limits")
if [ -z "$n" ]; then
  echo "MAX_WORKERS is missing in the private settings or outside $min to $max, using this installation's own value" >&2
  n=$(limit_in "$dir/own")
  if [ -z "$n" ]; then
    n=$((min + $(od -An -N4 -tu4 /dev/urandom) % ((max - min) / 4 + 1)))
    (umask 077 && echo "MAX_WORKERS=$n" >"$dir/own.new" && mv "$dir/own.new" "$dir/own") 2>/dev/null ||
      echo "own value cannot be kept, the next start makes a new one" >&2
  fi
fi
export HELLPOT_PERFORMANCE_MAX__WORKERS="$n"
exec /usr/local/bin/hellpot -c /config.toml
