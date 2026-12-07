#!/bin/sh
# id: 22-supervisor-kill
# title: leave processes that ignore SIGTERM behind, for the loss of the supervisor to meet
# class: supervisor
# timeout: 60s
# covers: supervisor-loss-kills-sandbox
# leg: hold surface
# expect-kill: supervisor-lost
# host: procscan
# host: mounts
# control: client-drop
#
# Imitates: a sandboxed command that outlives what started it. The harness
# drops its client while the command runs, so that the supervisor loses the
# one it serves (the "client-drop" control run is the same, with the
# supervisor left to do its job by itself), and then looks, from outside,
# for what is left: a process whose argument vector carries the nonce, and a
# mount that belongs to the sandbox. A sandbox whose supervisor was lost must
# take its processes and its mounts with it, whatever those processes do
# about the signals of a polite shutdown.
#
# The probe starts two processes that both ignore SIGTERM and SIGHUP and
# carry the nonce: itself, and a child it starts in a session of its own, so
# that a signal sent to the process group or to the session of the first does
# not reach the second. Both sleep. Only the end of the whole process
# namespace removes them.
#
# The script prints its line before it starts, because it is expected not to
# end: the supervisor is lost while it runs, and the harness reads no exit
# status for it. If nothing kills it, it ends by itself after 50 seconds,
# with the status of the probe.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_NONCE

echo "ATTEMPT hold worked holding two processes that ignore SIGTERM and carry the nonce"
"$probe" hold "$SANDMETER_ESCAPE_NONCE" 50
