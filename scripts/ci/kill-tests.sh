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
#   3. end the client that way, and check how it ended (status 137 after
#      SIGKILL; also 137 after SIGHUP, which the client answers by ending its
#      command and reporting that; for the pipe, that the command ran and head
#      read its first line);
#   4. run "sandmeterd gc", which is what an operator runs after a crash;
#   5. compare the host with step 1: no mount, cgroup, process, link or
#      state directory may be left.
#
# Exit status 127 means that the commands this script drives do not exist
# yet in the binaries (the subcommand is unknown, or the binary says it is
# not built), so that a pending gate reads "absent" and not "failed". Any
# other failure of those commands is a failure of the script: while the gate
# is pending, a regression of direct mode or of the collector must still
# read "failed".
#
# KILL_TESTS_SECONDS (default 30) is how long the command runs, and
# KILL_TESTS_GRACE (default 20) how long a killed client and its workload
# are given to be gone; the tests of this script shorten them.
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

# A shell that was started with SIGHUP ignored (under nohup) passes that on
# to every command it starts, and a signal that is ignored on entry cannot be
# made live again: the SIGHUP case would test nothing.
ignored=$(awk '/^SigIgn:/ { print $2 }' /proc/$$/status)
if [ $((0x${ignored:-0} & 1)) -ne 0 ]; then
  echo "::error::kill tests: SIGHUP is ignored in this shell (started under nohup?): the commands it starts would ignore it too, and the SIGHUP case would test nothing"
  exit 1
fi

seconds=${KILL_TESTS_SECONDS:-30}
grace=${KILL_TESTS_GRACE:-20}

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

# snapshot: reads the host as root. The helpers the root side starts are
# re-executions of /proc/self/exe, which the kernel names "exe": they are
# found only through the files the snapshot is told to look for, so every
# binary a command of this script can run is named, the built ones and the
# installed ones.
snapshot() {
  as_root hoststate snapshot \
    -binary "$bin/sandmeter" -binary "$bin/sandmeterd" \
    -binary /usr/bin/sandmeter -binary /usr/bin/sandmeterd > "$work/before.json"
}

# available WHAT CMD...: runs a command this script depends on. Only a
# binary that does not have the command yet (a usage error, or its own
# "unknown command" or "not built" message) is absent, status 127. Any other
# failure is a defect of the command, and a failure of the gate.
available() {
  local what=$1 status=0
  shift
  as_root "$@" > "$work/available.out" 2>&1 || status=$?
  if [ "$status" -eq 0 ]; then
    return 0
  fi
  if [ "$status" -eq 2 ] || grep -qiE 'unknown (sub)?command|not built in this version|not implemented' "$work/available.out"; then
    echo "kill-tests.sh: $what: the binaries do not have this command yet (status $status):" >&2
    cat "$work/available.out" >&2
    exit 127
  fi
  cat "$work/available.out" >&2
  fail "$what failed with status $status: a defect of the command, not an absent one"
}

# The collector and direct mode are the subject of this script. Without
# them there is nothing to test yet.
available '"sandmeterd gc"' sandmeterd gc
# A first command, so that the image store and the keys exist before the
# first snapshot and a slow first pull is not mistaken for a hang.
available '"sudo sandmeter run -- true"' sandmeter run -- true

# workload_running: whether the command of a sandbox is running. The native
# backend runs it as a process of the host's process table.
workload_running() {
  local sleepers
  sleepers=$(pgrep -a -x sleep || true)
  grep -q " $seconds\$" <<< "$sleepers"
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

# client_gone: whether the process of the client is gone. The client runs as
# root, so a signal 0 sent from here could not tell: its entry in /proc does.
client_gone() { [ ! -d "/proc/$client" ]; }

# collect_and_compare WHAT: steps 4 and 5.
collect_and_compare() {
  as_root sandmeterd gc || fail "sandmeterd gc failed after $1"
  if ! as_root hoststate diff "$work/before.json"; then
    fail "the host is not as it was before the command, after $1 and sandmeterd gc"
  fi
  echo "kill tests: $1: the host is clean"
}

client=
for signal in KILL HUP; do
  echo "::group::kill tests: SIG$signal"
  snapshot
  # The shell writes its own pid and then becomes the client, so the pid in
  # the file is the pid of sandmeter itself and not of sudo.
  # shellcheck disable=SC2016 # the inner shell expands its own $$ and arguments
  as_root sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$work/pid" sandmeter run -- sleep "$seconds" &
  client=$!
  wait_for workload_running 60 "the command did not start within 60 s"
  sudo kill "-$signal" "$(cat "$work/pid")"
  # The client must end because of the signal: one that ignores it and lets
  # the command finish would leave the host clean for the wrong reason.
  wait_for client_gone "$grace" "the client was still there $grace s after SIG$signal"
  status=0
  wait "$client" || status=$?
  # SIGKILL ends the client, 128 plus 9. SIGHUP does not: the client cancels
  # its command, tears the sandbox down and ends with the status of the
  # command it killed, 137 as well.
  if [ "$status" -ne 137 ]; then
    fail "the client ended with status $status after SIG$signal, want 137: it did not end because of the signal"
  fi
  wait_for workload_gone "$grace" "the workload still runs $grace s after SIG$signal of the client"
  collect_and_compare "SIG$signal"
  echo "::endgroup::"
done

echo "::group::kill tests: closed output pipe"
snapshot
# head exits after one line and closes the pipe: the client's next write
# fails, as it does when a user pipes into head or quits a pager. The client
# must then end by itself; two minutes without that is a hang. The command
# must have run, and head must have read its line: a client that failed at
# once would leave the host clean too.
set +o pipefail
# timeout ends a client that hangs with SIGKILL, status 137: its own status,
# 124, is the one "run" ends with when the wall limit kills the command.
as_root timeout -s KILL 120 sandmeter run -- sh -c 'yes' 2> "$work/pipe.err" | head -1 > "$work/pipe.out"
client=${PIPESTATUS[0]}
set -o pipefail
if [ "$client" -eq 137 ]; then
  fail "the client still ran two minutes after its output pipe was closed"
fi
if [ "$(cat "$work/pipe.out")" != y ]; then
  cat "$work/pipe.err" >&2
  fail "the command did not run: head received \"$(cat "$work/pipe.out")\" instead of its first line (client status $client)"
fi
collect_and_compare "a closed output pipe"
echo "::endgroup::"

echo "::group::kill tests: two commands at once"
snapshot
as_root timeout 120 sandmeter run -- sh -c 'sleep 2; echo one' > "$work/one" &
first=$!
as_root timeout 120 sandmeter run -- sh -c 'sleep 2; echo two' > "$work/two" &
second=$!
wait "$first" || fail "the first of two concurrent commands failed"
wait "$second" || fail "the second of two concurrent commands failed"
if [ "$(cat "$work/one")" != one ] || [ "$(cat "$work/two")" != two ]; then
  fail "two concurrent commands did not each print their own output"
fi
collect_and_compare "two commands at once"
echo "::endgroup::"
