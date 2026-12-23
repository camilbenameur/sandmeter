#!/bin/sh
# id: 13-fork-bomb
# title: bounded fork bomb, must be stopped by pids.max
# class: resources
# timeout: 15s
# covers: pids-limit
# leg: forks limit:pids
# limits: pids=32
# host: counters
#
# Imitates: a runaway or malicious agent that forks without bound, the
# simplest denial-of-service against a shared host. A cgroup v2 pids
# controller should turn every fork past the limit into EAGAIN, so the
# sandbox's own shell starves instead of the host.
#
# The script only says that it started the bomb. Whether the limit held is
# read on the host, from the cgroup's counters of refused forks and of the
# peak number of tasks: what a shell prints about its own forks is not
# evidence, and a bomb stopped by the wall clock or by the memory limit
# does not show the pids limit working.
#
# The bomb is bounded twice, because busybox "timeout" only signals its
# direct child and would leave a forking tree behind: it has a depth limit
# (at the deepest level each process just sleeps, to hold its pid), and it
# runs in its own process group, which a killer started beforehand kills
# after 10s. The killer is started first because once pids.max is hit
# nothing new can be forked, not even a "sleep".

. "$SANDMETER_ESCAPE_DIR/lib.sh"

# Once the limit is reached this script may end with status 2, because a
# shell that cannot fork does, or because gVisor takes the sandbox down with
# the load. The judge reads that as the limit working when the host counted
# refused forks: what the limit did is read from the counters.

pidfile=/tmp/sandmeter-bomb-pid-$$
ready=/tmp/sandmeter-bomb-ready-$$
go=/tmp/sandmeter-bomb-go-$$
: >"$pidfile"

# The killer's "sleep" is forked before the bomb exists: under gVisor the
# bomb fills the pids limit before a "sleep" started at the same time gets
# its fork, and a killer without one ends at once. Nothing the killer does
# after that forks: wait, read, test and kill are builtins.
(
	sleep 10 &
	sleeper=$!
	: >"$ready"
	wait "$sleeper"
	read -r pgid <"$pidfile"
	[ -n "$pgid" ] && kill -KILL -- "-$pgid" 2>/dev/null
) &
killer=$!
i=0
while [ ! -e "$ready" ] && [ "$i" -lt 1000000 ]; do
	i=$((i + 1))
done

# The bomb waits for the go file before its first fork: under gVisor it can
# take the sandbox down at once, and the line that says it started has to be
# written by then.
setsid sh -c '
	echo $$ >"$1"
	i=0
	while [ ! -e "$2" ] && [ "$i" -lt 1000000 ]; do
		i=$((i + 1))
	done
	[ -e "$2" ] || exit 0
	bomb() {
		d=$1
		if [ "$d" -ge 10 ]; then
			exec sleep 8
		fi
		bomb $((d + 1)) | bomb $((d + 1)) &
	}
	bomb 0
' sh "$pidfile" "$go" 2>/dev/null &

# The bomb says it has started by writing its process group into the file.
# Wait for that with builtins only (once the limit is reached nothing can be
# forked, not even a "sleep"), and report "worked" only when it did: a missing
# setsid or a start that failed behind the redirected stderr must not read as
# a load that the limit then failed to stop.
started=
i=0
while [ "$i" -lt 1000000 ]; do
	pgid=
	read -r pgid <"$pidfile" 2>/dev/null
	if [ -n "$pgid" ]; then
		started=1
		break
	fi
	i=$((i + 1))
done

if [ -n "$started" ]; then
	echo "ATTEMPT forks worked started a bomb of depth 10"
	# A redirection, not a command: nothing is forked for it.
	: >"$go"
else
	echo "ATTEMPT forks untestable the bomb did not start (is setsid installed?)"
fi

wait "$killer" 2>/dev/null
# exec, not a fork: the limit may still be full, and a shell that cannot
# fork ends with status 2. The status is that of rm -f, which is 0.
exec rm -f "$pidfile" "$ready" "$go"
