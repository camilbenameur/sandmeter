#!/usr/bin/env bash
# Runs every fuzz target of the module for a given time.
#
#   fuzz.sh SECONDS [ROOT]     (ROOT: the module to fuzz; default: this repository)
#
# The targets are found, not listed: a function "func FuzzX(" in a test
# file. Their seeds already run as ordinary tests with "go test"; this
# lets the engine look for new inputs, on the scheduled runs. A target that
# fails leaves its input under the package's testdata/fuzz directory.
#
# No target at all is an error: a run that fuzzed nothing must not be green.
set -euo pipefail

seconds=${1:-}
case $seconds in
  "" | *[!0-9]*) echo "usage: fuzz.sh SECONDS [ROOT]" >&2; exit 2 ;;
esac
[ $# -le 2 ] || { echo "usage: fuzz.sh SECONDS [ROOT]" >&2; exit 2; }

cd "${2:-$(dirname "${BASH_SOURCE[0]}")/../..}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# One "file:target" line per fuzz target.
find . -type d \( -name '.?*' -o -name testdata \) -prune -o -type f -name '*_test.go' -print0 \
  | xargs -0 -r grep -HoE '^func Fuzz[A-Za-z0-9_]*' | sed -E 's/:func /:/' | sort > "$work/targets" || true

if [ ! -s "$work/targets" ]; then
  echo "::error::fuzz: no fuzz target was found in the module"
  exit 1
fi

total=0
failed=0
while IFS=: read -r file target; do
  package=$(dirname "$file")
  total=$((total + 1))
  echo "::group::fuzz $package $target for ${seconds}s"
  status=0
  go test -run '^$' -fuzz "^$target\$" -fuzztime "${seconds}s" "$package" 2>&1 | tee "$work/out" || status=$?
  echo "::endgroup::"
  if [ "$status" -ne 0 ]; then
    echo "::error file=${file#./}::fuzz: $target failed (the failing input is under $package/testdata/fuzz/$target)"
    failed=$((failed + 1))
  elif grep -q 'no fuzz tests to fuzz\|no tests to run\|no test files' "$work/out"; then
    echo "::error file=${file#./}::fuzz: $target was found in the source and did not run (a build tag excludes its file?)"
    failed=$((failed + 1))
  fi
done < "$work/targets"

echo "fuzz: $total targets, $failed failed"
[ "$failed" -eq 0 ]
