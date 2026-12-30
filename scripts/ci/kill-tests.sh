#!/usr/bin/env bash
# Ends "sandmeter run" in the middle of a command, four ways, and checks what
# is left on the host before and after the collector has run; then runs the
# collector beside two live commands.
#
#   kill-tests.sh [BIN]     (default: $SANDMETER_BIN, then bin)
#
# BIN holds the built sandmeter, sandmeterd and hoststate (scripts/ci/build.sh).
# The commands run as root in direct mode: "sudo sandmeter run" starts its
# own worker, no service is involved. They have a network with an allowlist,
# so that a sandbox has everything on the host that one can have.
#
# For each of SIGKILL of the client, SIGKILL of its worker, SIGHUP of the
# client and a closed output pipe:
#   1. read the host (hoststate snapshot, and the nftables tables);
#   2. start a command that would run for 30 seconds;
#   3. end it that way, and check how the client ended (status 137 after
#      either SIGKILL; also 137 after SIGHUP, which is answered by ending the
#      command and reporting that; for the pipe, that the command ran and head
#      read its first line);
#   4. compare the host with step 1. A SIGKILL leaves nobody to clean up, so
#      something must be left: without that, the next step would prove
#      nothing. After the other two nothing may be left: "run" cleans up
#      itself, and the collector must not be what hides that it did not;
#   5. run "sandmeterd gc", which is what an operator runs after a crash;
#   6. compare the host with step 1: no mount, cgroup, process, link, table or
#      state directory may be left.
#
# Then one of three commands is killed, and the collector must remove what it
# left and nothing of the other two, which run on to their end.
#
# Exit status 127 means that the commands this script drives do not exist
# yet in the binaries (the subcommand is unknown, or the binary says it is
# not built), so that a pending gate reads "absent" and not "failed". Any
# other failure of those commands is a failure of the script: while the gate
# is pending, a regression of direct mode or of the collector must still
# read "failed".
#
# KILL_TESTS_SECONDS (default 30) is how long a command that is killed would
# run, KILL_TESTS_LIVE (default 25) how long the two beside the collector do,
# and KILL_TESTS_GRACE (default 20) how long a killed client and its workload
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
live=${KILL_TESTS_LIVE:-25}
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

# The address is one of a range kept for documentation: nothing is reached.
policy=$work/policy.toml
printf '[network]\nmode = "allowlist"\nallow = ["192.0.2.1:80"]\n' > "$policy"

# tables: the nftables tables of sandmeter, which hoststate does not read.
tables() {
  local all
  # Not through fail: the output of this function goes to a file.
  all=$(as_root nft list tables) || { echo "::error::kill tests: cannot list the nftables tables" >&2; exit 1; }
  grep ' sandmeter_' <<< "$all" || true
}

# snapshot: reads the host as root. The helpers the root side starts are
# re-executions of /proc/self/exe, which the kernel names "exe": they are
# found only through the files the snapshot is told to look for, so every
# binary a command of this script can run is named, the built ones and the
# installed ones. /run/sandmeter is listed one level deep, so the directory of
# the claims on network indexes is named too; -state replaces the state
# directory of an installation, which is listed by default, so that one is
# named as well.
snapshot() {
  as_root hoststate snapshot \
    -binary "$bin/sandmeter" -binary "$bin/sandmeterd" \
    -binary /usr/bin/sandmeter -binary /usr/bin/sandmeterd \
    -state /var/lib/sandmeter/state -state /run/sandmeter/net > "$work/before.json"
  tables > "$work/tables.before"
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
# A first command, so that the image store, the keys and the directories that
# sandmeter keeps exist before the first snapshot, and a slow first pull is not
# mistaken for a hang.
available '"sudo sandmeter run -- true"' sandmeter run -policy "$policy" -- true

# running COUNT SECONDS: whether at least COUNT commands "sleep SECONDS" run.
# The native backend runs them as processes of the host's process table.
running() {
  local sleepers
  sleepers=$(pgrep -a -x sleep || true)
  [ "$(grep -c " $2\$" <<< "$sleepers")" -ge "$1" ]
}

# gone PID: whether the process is gone. It runs as root, so a signal 0 sent
# from here could not tell: its entry in /proc does.
gone() { [ ! -d "/proc/$1" ]; }

not() { ! "$@"; }

# wait_for SECONDS WHAT CONDITION...
wait_for() {
  local deadline=$((SECONDS + $1)) what=$2
  shift 2
  until "$@"; do
    [ "$SECONDS" -lt "$deadline" ] || fail "$what"
    sleep 0.2
  done
}

# start: runs a command that sleeps for $seconds. It sets client, the job of
# this shell, pid, the process of sandmeter, and worker, the process it
# started to do the work.
start() {
  # The shell writes its own pid and then becomes the client, so the pid in
  # the file is the pid of sandmeter itself and not of sudo.
  # shellcheck disable=SC2016 # the inner shell expands its own $$ and arguments
  as_root sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$work/pid" sandmeter run -policy "$policy" -- sleep "$seconds" &
  client=$!
  wait_for 60 "the command did not start within 60 s" running 1 "$seconds"
  pid=$(cat "$work/pid")
  worker=$(pgrep -P "$pid" || true)
  if [ "$(wc -w <<< "$worker")" -ne 1 ]; then
    fail "the client has not one child, its worker, but \"$worker\" (a client that is already in a mount namespace of its own starts none)"
  fi
}

# all_gone WHAT: waits for the end of the client, its worker and its command.
all_gone() {
  wait_for "$grace" "the client was still there $grace s after $1" gone "$client"
  wait_for "$grace" "the worker still runs $grace s after $1" gone "$worker"
  wait_for "$grace" "the workload still runs $grace s after $1" not running 1 "$seconds"
}

# left WHAT: something of the sandbox is on the host, its table included.
left() {
  local status=0
  as_root hoststate diff "$work/before.json" || status=$?
  if [ "$status" -ne 1 ]; then
    fail "nothing is left on the host after $1 (hoststate: status $status): the collector has nothing to collect, and this test proves nothing"
  fi
  tables > "$work/tables"
  if cmp -s "$work/tables.before" "$work/tables"; then
    fail "no nftables table is left after $1: the collector has none to collect, and this test proves nothing"
  fi
}

# clean WHEN: the host is as the snapshot found it.
clean() {
  if ! as_root hoststate diff "$work/before.json"; then
    fail "the host is not as it was before the command, $1"
  fi
  tables > "$work/tables"
  if ! diff "$work/tables.before" "$work/tables"; then
    fail "the nftables tables are not as they were before the command, $1"
  fi
}

# collect WHAT: runs the collector, after which the host is clean.
collect() {
  as_root sandmeterd gc || fail "sandmeterd gc failed after $1"
  clean "after $1 and sandmeterd gc"
  echo "kill tests: $1: the host is clean"
}

for how in "KILL client" "KILL worker" "HUP client"; do
  read -r signal victim <<< "$how"
  what="SIG$signal of the $victim"
  echo "::group::kill tests: $what"
  snapshot
  start
  if [ "$victim" = worker ]; then
    sudo kill "-$signal" "$worker"
  else
    sudo kill "-$signal" "$pid"
  fi
  # The client must end because of the signal: one that ignores it and lets
  # the command finish would leave the host clean for the wrong reason.
  all_gone "$what"
  status=0
  wait "$client" || status=$?
  # SIGKILL ends the client, 128 plus 9, or its worker, whose status the
  # client passes on. SIGHUP does not: the worker cancels its command, tears
  # the sandbox down and ends with the status of the command it killed, 137
  # as well.
  if [ "$status" -ne 137 ]; then
    fail "the client ended with status $status after $what, want 137: it did not end because of the signal"
  fi
  if [ "$signal" = KILL ]; then
    left "$what"
  else
    clean "after $what, although nothing kept it from cleaning up"
  fi
  collect "$what"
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
as_root timeout -s KILL 120 sandmeter run -policy "$policy" -- sh -c 'yes' 2> "$work/pipe.err" | head -1 > "$work/pipe.out"
client=${PIPESTATUS[0]}
set -o pipefail
if [ "$client" -eq 137 ]; then
  fail "the client still ran two minutes after its output pipe was closed"
fi
if [ "$(cat "$work/pipe.out")" != y ]; then
  cat "$work/pipe.err" >&2
  fail "the command did not run: head received \"$(cat "$work/pipe.out")\" instead of its first line (client status $client)"
fi
clean "after a closed output pipe, although nothing kept it from cleaning up"
collect "a closed output pipe"
echo "::endgroup::"

echo "::group::kill tests: the collector beside two commands"
snapshot
start
killed=$client
as_root timeout 120 sandmeter run -policy "$policy" -- sh -c "sleep $live; echo one" > "$work/one" &
first=$!
as_root timeout 120 sandmeter run -policy "$policy" -- sh -c "sleep $live; echo two" > "$work/two" &
second=$!
wait_for 60 "two commands at once did not start within 60 s" running 2 "$live"
sudo kill -KILL "$pid"
all_gone "SIGKILL of the client beside two others"
wait "$killed" || true
as_root sandmeterd gc || fail "sandmeterd gc failed beside two live sandboxes"
# Both must still run now, or the collector was not beside them. Their rules
# are what keeps them to the allowlist.
if ! running 2 "$live"; then
  fail "the two commands no longer run after sandmeterd gc: it ended them, or it took longer than they did"
fi
tables > "$work/tables"
if [ "$(wc -l < "$work/tables")" -ne $(($(wc -l < "$work/tables.before") + 2)) ]; then
  cat "$work/tables"
  fail "sandmeterd gc beside two live sandboxes did not leave their two nftables tables, and only those"
fi
wait "$first" || fail "the first of two concurrent commands failed"
wait "$second" || fail "the second of two concurrent commands failed"
if [ "$(cat "$work/one")" != one ] || [ "$(cat "$work/two")" != two ]; then
  fail "two concurrent commands did not each print their own output"
fi
clean "after two commands at once and sandmeterd gc beside them"
collect "two commands at once"
echo "::endgroup::"
