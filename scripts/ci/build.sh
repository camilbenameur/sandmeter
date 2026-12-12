#!/usr/bin/env bash
# Builds the commands of the module into a directory, for the jobs that run
# them: each of sandmeter, sandmeterd, sandmeter-probe and sandmeter-lab
# whose source directory exists, and the host-state command the jobs compare
# the host with.
#
#   build.sh [DIR]     (default: bin)
#
# The probe is built static: it runs inside a sandbox whose image has no
# libraries of the host.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
out=${1:-bin}
mkdir -p "$out"

for name in sandmeter sandmeterd sandmeter-probe sandmeter-lab; do
  if [ ! -d "cmd/$name" ]; then
    echo "build.sh: cmd/$name does not exist, not built"
    continue
  fi
  if [ "$name" = sandmeter-probe ]; then
    CGO_ENABLED=0 go build -o "$out/$name" "./cmd/$name"
  else
    go build -o "$out/$name" "./cmd/$name"
  fi
done
go build -o "$out/hoststate" ./internal/testhost/cmd/hoststate
ls -l "$out"
