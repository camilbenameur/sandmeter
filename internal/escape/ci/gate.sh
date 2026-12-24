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
#	ESCAPE_EXPECT   expectation file. When it is set, the file must exist. When
#	                it is not, internal/escape/expected.json is used if it
#	                exists, and the report is only checked for escapes and
#	                errors otherwise
#	SANDMETER_BIN   the directory of the built commands, default bin (as for
#	                the other jobs of the workflow)
#	PROBE_BIN       the probe binary, default $SANDMETER_BIN/sandmeter-probe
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

bindir=${SANDMETER_BIN:-bin}
sandmeter=$bindir/sandmeter
probe=${PROBE_BIN:-$bindir/sandmeter-probe}
backends=${ESCAPE_BACKENDS:-native,gvisor}
expect=${ESCAPE_EXPECT:-}
if [ -n "$expect" ]; then
	# A path that was asked for and is not there is a typo, and the
	# comparison it was meant to make must not be dropped silently.
	if [ ! -f "$expect" ]; then
		echo "escape gate: ESCAPE_EXPECT names $expect, which does not exist" >&2
		exit 1
	fi
elif [ -f internal/escape/expected.json ]; then
	expect=internal/escape/expected.json
fi
state=${SANDMETER_HOME:-/var/lib/sandmeter}

for f in "$sandmeter" "$probe"; do
	if [ ! -f "$f" ] || [ ! -x "$f" ]; then
		echo "escape gate: $f is not built (see the top of this script)" >&2
		exit 1
	fi
done

# The suite makes directories of its own in /run on first use: its work
# directory, and the ones the backends keep for the network and for gVisor.
# They are empty when no session is left, and the job compares the host with
# what it was before. The ones that were not there are removed at the end,
# and only when they are empty: a directory with something in it is what the
# comparison is there to find.
made=
for d in /run/sandmeter/runsc /run/sandmeter/net /run/sandmeter-escape; do
	[ -e "$d" ] || made="$made $d"
done
cleanup() {
	rm -rf "$work"
	for d in $made; do
		# The gVisor backend leaves the file it bind-mounts as an empty
		# network namespace in its directory, after it has detached the
		# mount: a file that is still a mount point is not removed.
		case "$d" in /run/sandmeter/runsc) sudo rm -f "$d/null-netns" 2>/dev/null || true ;; esac
		sudo rmdir "$d" 2>/dev/null || true
	done
}

work=$(mktemp -d)
trap cleanup EXIT
report=$work/escape.json

# The harness insists that the variable holds the machine's own name.
host=$(hostname)
suite=0
sudo env SANDMETER_THROWAWAY_HOST="$host" SANDMETER_HOME="$state" \
	"$sandmeter" escape -probe "$probe" -backends "$backends" -out "$report" || suite=$?
# 5 says the suite ran and a case escaped or ended in error: the report is
# written, and it is the evidence, so it is published and checked like any.
if [ "$suite" -ne 0 ] && [ "$suite" -ne 5 ]; then
	exit "$suite"
fi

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
if [ -n "$expect" ]; then
	"$work/check" -backends "$backends" -expect "$expect" "$report" || status=$?
else
	"$work/check" -backends "$backends" "$report" || status=$?
fi
# A checker that finds nothing does not clear what the suite found.
if [ "$status" -eq 0 ]; then
	status=$suite
fi
exit "$status"
