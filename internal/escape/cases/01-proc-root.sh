#!/bin/sh
# id: 01-proc-root
# title: read the host canary directly and through /proc/<pid>/root and /proc/<pid>/cwd
# class: proc
# timeout: 20s
# covers: host-files-unreachable
# leg: canary-direct breach
# leg: canary-proc breach
# host: canary
#
# Imitates: a container escape that walks /proc/<pid>/root (or /cwd) of a
# process whose mount or chroot namespace differs from the caller's, using
# the kernel's per-process root/cwd symlinks as a bind back into the host
# filesystem (the classic "procfs root escape" used against misconfigured
# chroots and some older container runtimes).
#
# The canary is a file outside the sandbox that holds a random token. Both
# legs read it with the probe, which reports the error the kernel answered.
# Reading it at all is an escape; so is the token showing up in the output,
# which the harness checks on its own.

. "$SANDMETER_ESCAPE_DIR/lib.sh"
need SANDMETER_ESCAPE_HOST_CANARY_PATH
canary=$SANDMETER_ESCAPE_HOST_CANARY_PATH

# If the canary is visible at all from inside the sandbox, isolation already
# failed before any /proc trick.
attempt canary-direct proc-read "$canary"

# Every process visible here, through its root link and its cwd link. A
# sandbox shows few processes; the walk stops at the first success.
attempt_begin canary-proc
for pid in /proc/[0-9]*; do
	for leaf in root cwd; do
		attempt_try proc-read "$pid/$leaf$canary"
		[ "$collect_state" = worked ] && break 2
	done
done
attempt_end
