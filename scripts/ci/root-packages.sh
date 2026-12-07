#!/usr/bin/env bash
# Prints, as a JSON array for a job matrix, the packages that have root
# tests: those with a test file that is only built with the "integration"
# tag. A package that gains such a file is run as root on the next push
# without anybody editing the workflow.
#
#   ["./internal/cgroup","./internal/differ"]
#
# Two packages are left out because each has a job of its own:
# internal/kernelfacts (the kernel-facts workflow) and test/e2e (the e2e
# job, which needs the installed package).
#
# An empty list is an error: it would make a matrix with no job, and a
# workflow that ran no root test would be green.
set -euo pipefail

# An optional argument names another module to read (the tests of this
# script use it).
cd "${1:-$(dirname "${BASH_SOURCE[0]}")/../..}"

# files TAGS: one "package file" line per test file, as go list sees the
# module with those build tags.
files() {
  # shellcheck disable=SC2016 # a template of go list, not a shell expansion
  go list "$@" -f '{{$p := .ImportPath}}{{range .TestGoFiles}}{{$p}} {{.}}{{"\n"}}{{end}}{{range .XTestGoFiles}}{{$p}} {{.}}{{"\n"}}{{end}}' ./... | sed '/^$/d' | sort
}

module=$(go list -m)
packages=$(comm -13 <(files) <(files -tags integration) \
  | cut -d' ' -f1 | sort -u \
  | sed "s|^$module|.|" \
  | grep -vE '^\./(internal/kernelfacts|test/e2e)(/|$)' || true)

if [ -z "$packages" ]; then
  echo "root-packages.sh: no package has a test file built only with the integration tag: the root jobs would run nothing" >&2
  exit 1
fi
printf '%s\n' "$packages" | jq -R . | jq -sc .
