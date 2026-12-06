#!/bin/sh
# Runs the escape suite as root on both backends and fails the job when the
# result must not be published as it is: a case escaped, the instrument
# failed, or a row differs from the committed expectation.
#
# Called from the repository root, on a throwaway continuous-integration
# machine, with the binaries already built:
#
#	CGO_ENABLED=0 go build -o bin/sandmeter-probe ./cmd/sandmeter-probe
#	go build -o bin/sandmeter ./cmd/sandmeter
#	internal/escape/ci/gate.sh
#
# The suite lets sandboxed scripts try to change kernel settings of the host
# and listens on its addresses, which they do reach if the isolation fails.
# The script declares the machine disposable to the harness itself, and for
# that reason refuses to run anywhere that is not a CI runner.
#
# Environment (all optional):
#	ESCAPE_OUT      copy the JSON report to this path, for upload
#	ESCAPE_BACKENDS backends to run, default native,gvisor
#	ESCAPE_EXPECT   expectation file, default internal/escape/expected.json;
#	                used only when the file exists
#	SANDMETER_BIN   the sandmeter binary, default bin/sandmeter
#	PROBE_BIN       the probe binary, default bin/sandmeter-probe
#	SANDMETER_HOME  the state directory, default /var/lib/sandmeter
#
# Exit status: 0 clean, 5 an escape, an instrument error or a deviation from
# the expectation, anything else the suite or the checker failing.

set -eu

if [ "${CI:-}" != true ]; then
	echo "escape gate: refusing to run: this is not a CI runner (CI is not set to true)." >&2
	echo "The suite is for machines that can be thrown away. Run it by hand there with" >&2
	echo "SANDMETER_THROWAWAY_HOST=\$(hostname) sudo -E bin/sandmeter escape -probe bin/sandmeter-probe." >&2
	exit 1
fi

sandmeter=${SANDMETER_BIN:-bin/sandmeter}
probe=${PROBE_BIN:-bin/sandmeter-probe}
backends=${ESCAPE_BACKENDS:-native,gvisor}
expect=${ESCAPE_EXPECT:-internal/escape/expected.json}
state=${SANDMETER_HOME:-/var/lib/sandmeter}

for f in "$sandmeter" "$probe"; do
	if [ ! -x "$f" ]; then
		echo "escape gate: $f is not built (see the top of this script)" >&2
		exit 1
	fi
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
report=$work/escape.json

# The harness insists that the variable holds the machine's own name.
host=$(hostname)
sudo env SANDMETER_THROWAWAY_HOST="$host" SANDMETER_HOME="$state" \
	"$sandmeter" escape -probe "$probe" -backends "$backends" -out "$report"

if [ ! -s "$report" ]; then
	echo "escape gate: the suite wrote no report" >&2
	exit 1
fi
if [ -n "${ESCAPE_OUT:-}" ]; then
	cp "$report" "$ESCAPE_OUT"
fi

# Built, not run with "go run", which turns the checker's status into 1.
go build -o "$work/check" ./internal/escape/cmd/check
status=0
if [ -f "$expect" ]; then
	"$work/check" -expect "$expect" "$report" || status=$?
else
	"$work/check" "$report" || status=$?
fi
exit "$status"
