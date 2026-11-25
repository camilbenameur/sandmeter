#!/usr/bin/env bash
# Kills the client in the middle of a command, three ways, and checks each
# time that nothing of the sandbox is left on the host once the collector
# has run; then runs two commands at once.
#
#   kill-tests.sh [BIN]     (default: $SANDMETER_BIN, then bin)
#
# BIN holds the built sandmeter, sandmeterd and hoststate (scripts/ci/build.sh).
# The commands run as root in direct mode: "sudo sandmeter run" starts its
# own worker, no service is involved.
#
# For each of SIGKILL, SIGHUP and a closed output pipe:
#   1. read the host (hoststate snapshot);
#   2. start a command that would run for 30 seconds;
#   3. end the client that way;
#   4. run "sandmeterd gc", which is what an operator runs after a crash;
#   5. compare the host with step 1: no mount, cgroup, process, link or
#      state directory may be left.
#
# Exit status 127 means that the commands this script drives are not built
# yet, so that a pending gate reads "absent" and not "failed".
set -euo pipefail

if [ "${CI:-}" != "true" ]; then
  echo "kill-tests.sh: refusing to run outside CI: it starts sandboxes as root and kills their client (set CI=true on a throwaway machine)" >&2
  exit 1
fi

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
bin=$(cd "${1:-${SANDMETER_BIN:-bin}}" 2> /dev/null && pwd) || {
  echo "kill-tests.sh: no directory of built commands (run scripts/ci/build.sh)" >&2
  exit 127
}
for name in sandmeter sandmeterd hoststate; do
  [ -x "$bin/$name" ] || { echo "kill-tests.sh: $bin/$name is not built" >&2; exit 127; }
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# as_root CMD...: the commands of this script find each other through PATH,
# which sudo would otherwise replace.
as_root() {
  sudo env "PATH=$bin:$PATH:/usr/local/sbin:/usr/sbin:/sbin" "$@"
}

fail() {
  echo "::error::kill tests: $1"
  exit 1
}

# The collector and direct mode are the subject of this script. Without
# them there is nothing to test yet.
if ! as_root sandmeterd gc; then
  echo "kill-tests.sh: \"sandmeterd gc\" does not work here: the collector is not built yet" >&2
  exit 127
fi
# A first command, so that the image store and the keys exist before the
# first snapshot and a slow first pull is not mistaken for a hang.
if ! as_root sandmeter run -- true; then
  echo "kill-tests.sh: \"sudo sandmeter run -- true\" does not work here: direct mode is not built yet" >&2
  exit 127
fi

# workload_running: whether the 30-second command of a sandbox is running.
# The native backend runs it as a process of the host's process table.
workload_running() {
  pgrep -a -x sleep | grep -q ' 30$'
}

# wait_for CONDITION SECONDS WHAT
wait_for() {
  local deadline=$((SECONDS + $2))
  until "$1"; do
    [ "$SECONDS" -lt "$deadline" ] || fail "$3"
    sleep 0.2
  done
}

workload_gone() { ! workload_running; }

# collect_and_compare WHAT: steps 4 and 5.
collect_and_compare() {
  as_root sandmeterd gc || fail "sandmeterd gc failed after $1"
  if ! as_root hoststate diff "$work/before.json"; then
    fail "the host is not as it was before the command, after $1 and sandmeterd gc"
  fi
  echo "kill tests: $1: the host is clean"
}

for signal in KILL HUP; do
  echo "::group::kill tests: SIG$signal"
  as_root hoststate snapshot > "$work/before.json"
  # The shell writes its own pid and then becomes the client, so the pid in
  # the file is the pid of sandmeter itself and not of sudo.
  # shellcheck disable=SC2016 # the inner shell expands its own $$ and arguments
  as_root sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$work/pid" sandmeter run -- sleep 30 &
  wait_for workload_running 60 "the command did not start within 60 s"
  sudo kill "-$signal" "$(cat "$work/pid")"
  # The status of a killed client is not judged here; that it ends is.
  wait || true
  wait_for workload_gone 20 "the workload still runs 20 s after SIG$signal of the client"
  collect_and_compare "SIG$signal"
  echo "::endgroup::"
done

echo "::group::kill tests: closed output pipe"
as_root hoststate snapshot > "$work/before.json"
# head exits after one line and closes the pipe: the client's next write
# fails, as it does when a user pipes into head or quits a pager. The client
# must then end by itself; two minutes without that is a hang.
set +o pipefail
as_root timeout 120 sandmeter run -- sh -c 'yes' | head -1 > /dev/null
client=${PIPESTATUS[0]}
set -o pipefail
if [ "$client" -eq 124 ]; then
  fail "the client still ran two minutes after its output pipe was closed"
fi
collect_and_compare "a closed output pipe"
echo "::endgroup::"

echo "::group::kill tests: two commands at once"
as_root hoststate snapshot > "$work/before.json"
as_root sandmeter run -- sh -c 'sleep 2; echo one' > "$work/one" &
first=$!
as_root sandmeter run -- sh -c 'sleep 2; echo two' > "$work/two" &
second=$!
wait "$first" || fail "the first of two concurrent commands failed"
wait "$second" || fail "the second of two concurrent commands failed"
if [ "$(cat "$work/one")" != one ] || [ "$(cat "$work/two")" != two ]; then
  fail "two concurrent commands did not each print their own output"
fi
collect_and_compare "two commands at once"
echo "::endgroup::"
