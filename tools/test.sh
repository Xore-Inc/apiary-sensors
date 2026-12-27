#!/usr/bin/env bash
# The tests of the add-ons, and only of those that changed (docs/addons/EXAMPLE.md).
#
#   tools/test.sh [NAME...]        these add-ons, or all of them
#   tools/test.sh --since COMMIT   the add-ons changed since COMMIT; all of them when a shared
#                                  file changed
#
# Go modules: gofmt, vet, test. Python: every test_*.py below the add-on (with the libraries of a
# requirements.txt beside it), and the check_*.py in its tests/ folder. Then the golden tests, unless GOLDEN=0. Needs go, uv and Docker.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1

names=()
shared='^(tools|schema|contracts|personas)/|^\.github/workflows/|^pyproject\.toml$'
if [ "${1:-}" = --since ]; then
  changed=$(git diff --name-only --no-renames "$2" HEAD)
  if ! grep -qE "$shared" <<<"$changed"; then
    mapfile -t names < <(sed -nE 's#^addons/([a-z][^/]*)/.*#\1#p' <<<"$changed" | sort -u)
    [ "${#names[@]}" -gt 0 ] || {
      echo "no add-on changed"
      exit 0
    }
  fi
else
  names=("$@")
fi
if [ "${#names[@]}" -eq 0 ]; then
  for d in addons/[a-z]*/; do names+=("$(basename "$d")"); done
fi

run() {
  echo "== $*"
  "$@"
}
extra=() # what the test being run needs on top
py() { run uv run -q --no-project --with pyyaml --with pytest --with jsonschema==4.26.0 "${extra[@]}" python "$@"; }

golden=()
for name in "${names[@]}"; do
  dir=addons/$name
  [ -d "$dir" ] || continue # a removed add-on
  while IFS= read -r mod; do
    (
      cd "${mod%/go.mod}"
      echo "== ${mod%/go.mod}"
      unformatted=$(gofmt -l .)
      [ -z "$unformatted" ] || {
        echo "gofmt: $unformatted" >&2
        exit 1
      }
      go vet ./...
      go test ./...
      # A lab build (`-tags lab`) is tested as well where a module has one.
      if grep -qs '^//go:build lab$' ./*.go; then
        go vet -tags lab ./...
        go test -tags lab ./...
      fi
    )
  done < <(git ls-files "$dir/**/go.mod")
  # One process per file: the tests load patch modules that share names.
  while IFS= read -r t; do
    # Tests that need libraries of their image name them in a requirements.txt beside them.
    [ ! -f "${t%/*}/requirements.txt" ] || extra=(--with-requirements "${t%/*}/requirements.txt")
    py -m pytest -q -p no:cacheprovider "$t"
    extra=()
  done < <(git ls-files "$dir/**/test_*.py")
  while IFS= read -r t; do
    py "$t"
  done < <(git ls-files "$dir/tests/check_*.py")
  [ ! -d "$dir/golden/logs" ] || golden+=("$name")
done
if [ "${GOLDEN:-1}" = 1 ] && [ "${#golden[@]}" -gt 0 ]; then
  run uv run -q --no-project --with pyyaml --with jsonschema==4.26.0 \
    bash tools/golden/test_golden.sh "${golden[@]}"
fi
